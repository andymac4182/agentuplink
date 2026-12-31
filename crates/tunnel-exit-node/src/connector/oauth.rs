//! OAuth 2.0 device authorization for public clients (RFC 8628).
//!
//! Endpoints are operator inputs, never taken from a tunnel or a challenge.
//! This client neither launches a browser nor persists credentials.

use std::{fmt, future::Future, pin::Pin, sync::Arc, time::Duration};

use http::{Request, StatusCode, header};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use super::join;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const MAX_TOKEN: usize = 8192;
const MAX_LIFETIME: u64 = 400 * 86400;

/// Safe to report. No response bodies, endpoint URLs or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    Configuration,
    Unavailable,
    InvalidResponse,
    Denied,
    Expired,
    SignedOut,
    WrongOrigin,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "invalid OAuth client settings",
            Self::Unavailable => "the authorization server is unavailable",
            Self::InvalidResponse => "invalid OAuth response",
            Self::Denied => "the sign-in was refused",
            Self::Expired => "the sign-in request expired",
            Self::SignedOut => "sign in again",
            Self::WrongOrigin => "the credential is for another origin",
        })
    }
}

impl std::error::Error for AuthError {}

/// Show the URL and the separate user code. Only the OAuth client sees the
/// secret device code. The complete URL falls back to the ordinary URL.
#[derive(Clone, Deserialize)]
pub struct SignIn {
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Challenge {
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    device_code: String,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct Response {
    access_token: String,
    token_type: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

/// Bearer material suitable for an HTTP header. Debug output is redacted.
#[derive(Clone)]
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    pub fn new(value: String) -> Result<Self, AuthError> {
        let value = Zeroizing::new(value);
        let data = value.trim_end_matches('=');
        if data.is_empty()
            || value.len() > MAX_TOKEN
            || !data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        {
            return Err(AuthError::InvalidResponse);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken([redacted])")
    }
}

/// The caller decides whether to store a refresh token. If the provider
/// rotates it, replace the previous value atomically before reusing it.
pub struct Grant {
    pub access: AccessToken,
    pub expires_in: Option<Duration>,
    pub refresh: Option<Zeroizing<String>>,
    pub scope: Option<String>,
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

fn text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_TOKEN && !s.chars().any(char::is_control)
}

fn https(s: &str) -> Result<Url, AuthError> {
    let url = Url::parse(s).map_err(|_| AuthError::Configuration)?;
    if !text(s)
        || url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(AuthError::Configuration);
    }
    Ok(url)
}

fn resource(s: &str) -> Result<Url, AuthError> {
    let url = https(s)?;
    if url.path() != "/" || url.query().is_some() {
        return Err(AuthError::Configuration);
    }
    Ok(url)
}

/// A public client. The device and token endpoints can have different origins.
/// POSTs use form encoding, verified TLS, bounded responses and no redirects.
#[derive(Clone)]
pub struct DeviceCodeClient {
    device: Url,
    token: Url,
    client_id: String,
    audience: Option<String>,
    scope: Option<String>,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
}

impl DeviceCodeClient {
    /// Use the public root set. A private issuer can supply a separate trust
    /// configuration through [`Self::with_tls`].
    pub fn new(device: &str, token: &str, client_id: &str) -> Result<Self, AuthError> {
        let tls = tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
            super::public_ca_pem().as_bytes(),
            &[b"http/1.1"],
        )
        .map_err(|_| AuthError::Configuration)?;
        Self::with_tls(device, token, client_id, tls)
    }

    pub fn with_tls(
        device: &str,
        token: &str,
        client_id: &str,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, AuthError> {
        if !text(client_id) {
            return Err(AuthError::Configuration);
        }
        Ok(Self {
            device: https(device)?,
            token: https(token)?,
            client_id: client_id.into(),
            audience: None,
            scope: None,
            tls,
            proxy: None,
        })
    }

    pub fn with_audience(mut self, audience: &str) -> Result<Self, AuthError> {
        if !text(audience) {
            return Err(AuthError::Configuration);
        }
        self.audience = Some(audience.into());
        Ok(self)
    }

    pub fn with_scope(mut self, scope: &str) -> Result<Self, AuthError> {
        if !text(scope) {
            return Err(AuthError::Configuration);
        }
        self.scope = Some(scope.into());
        Ok(self)
    }

    pub(super) fn through(mut self, proxy: Option<(String, u16)>) -> Self {
        self.proxy = proxy;
        self
    }

    async fn post(
        &self,
        endpoint: &Url,
        fields: &[(&str, &str)],
    ) -> Result<bytes::Bytes, PollError> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let path = &endpoint[url::Position::BeforePath..];
        let request =
            Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let (status, body) = join::send(
            endpoint.as_str(),
            request,
            body.into_bytes(),
            self.tls.clone(),
            self.proxy.clone(),
        )
        .await
        .map_err(|_| PollError::Retry)?;
        if status == StatusCode::OK {
            return Ok(body);
        }
        if status.is_redirection() {
            return Err(AuthError::InvalidResponse.into());
        }
        #[derive(Deserialize)]
        struct Problem {
            error: String,
        }
        let problem = serde_json::from_slice::<Problem>(&body).ok();
        Err(match problem.as_ref().map(|p| p.error.as_str()) {
            Some("authorization_pending") => PollError::Pending,
            Some("slow_down") => PollError::Slow,
            Some("access_denied") => AuthError::Denied.into(),
            Some("expired_token") => AuthError::Expired.into(),
            Some("invalid_grant") => AuthError::SignedOut.into(),
            None if status.is_server_error() => PollError::Retry,
            _ => AuthError::InvalidResponse.into(),
        })
    }

    /// Display the prompt once, then wait up to the issuer's deadline. Drop
    /// this future to cancel. A prompt never includes the polling secret.
    pub async fn authorize(&self, show: impl FnOnce(&SignIn)) -> Result<Grant, AuthError> {
        let mut fields = vec![("client_id", self.client_id.as_str())];
        if let Some(audience) = &self.audience {
            fields.push(("audience", audience));
        }
        if let Some(scope) = &self.scope {
            fields.push(("scope", scope));
        }
        let bytes = self
            .post(&self.device, &fields)
            .await
            .map_err(PollError::terminal)?;
        let challenge: Challenge =
            serde_json::from_slice(&bytes).map_err(|_| AuthError::InvalidResponse)?;
        let code = Zeroizing::new(challenge.device_code);
        let complete = challenge
            .verification_uri_complete
            .unwrap_or_else(|| challenge.verification_uri.clone());
        if !text(&code)
            || !text(&challenge.user_code)
            || challenge.user_code.len() > 256
            || https(&challenge.verification_uri).is_err()
            || https(&complete).is_err()
            || !(1..=86400).contains(&challenge.expires_in)
        {
            return Err(AuthError::InvalidResponse);
        }
        let start = Instant::now();
        let until = start + Duration::from_secs(challenge.expires_in);
        show(&SignIn {
            user_code: challenge.user_code,
            verification_uri: challenge.verification_uri,
            verification_uri_complete: complete,
        });
        let fields = [
            ("grant_type", GRANT),
            ("client_id", self.client_id.as_str()),
            ("device_code", code.as_str()),
        ];
        let mut interval = challenge.interval.unwrap_or(5).max(1);
        loop {
            let delay = Duration::from_secs(interval);
            if delay >= until.saturating_duration_since(Instant::now()) {
                return Err(AuthError::Expired);
            }
            tokio::time::sleep(delay).await;
            if Instant::now() >= until {
                return Err(AuthError::Expired);
            }
            let result = tokio::time::timeout_at(until, self.post(&self.token, &fields))
                .await
                .map_err(|_| AuthError::Expired)?;
            match result {
                Ok(body) => return grant(&body, None, self.scope.as_deref()),
                Err(PollError::Pending) => {}
                Err(PollError::Slow) => interval = interval.saturating_add(5),
                Err(PollError::Retry) => interval = interval.saturating_mul(2),
                Err(PollError::Stop(error)) => return Err(error),
            }
        }
    }

    /// Use a refresh token from the same issuer and client registration.
    /// An omitted replacement keeps the previous refresh token.
    pub async fn refresh(&self, previous: &str, scope: Option<&str>) -> Result<Grant, AuthError> {
        if !text(previous) {
            return Err(AuthError::SignedOut);
        }
        let fields = [
            ("grant_type", "refresh_token"),
            ("client_id", self.client_id.as_str()),
            ("refresh_token", previous),
        ];
        let body = self
            .post(&self.token, &fields)
            .await
            .map_err(PollError::terminal)?;
        grant(&body, Some(previous), scope)
    }
}

enum PollError {
    Pending,
    Slow,
    Retry,
    Stop(AuthError),
}

impl From<AuthError> for PollError {
    fn from(value: AuthError) -> Self {
        Self::Stop(value)
    }
}

impl PollError {
    fn terminal(self) -> AuthError {
        match self {
            Self::Stop(error) => error,
            Self::Retry => AuthError::Unavailable,
            _ => AuthError::InvalidResponse,
        }
    }
}

fn grant(bytes: &[u8], previous: Option<&str>, scope: Option<&str>) -> Result<Grant, AuthError> {
    let response: Response =
        serde_json::from_slice(bytes).map_err(|_| AuthError::InvalidResponse)?;
    if !response.token_type.eq_ignore_ascii_case("bearer")
        || response
            .expires_in
            .is_some_and(|secs| !(1..=MAX_LIFETIME).contains(&secs))
        || response
            .refresh_token
            .as_deref()
            .is_some_and(|token| !text(token))
        || response
            .scope
            .as_deref()
            .is_some_and(|value| !value.is_empty() && !text(value))
    {
        return Err(AuthError::InvalidResponse);
    }
    Ok(Grant {
        access: AccessToken::new(response.access_token)?,
        expires_in: response.expires_in.map(Duration::from_secs),
        refresh: response
            .refresh_token
            .or_else(|| previous.map(str::to_owned))
            .map(Zeroizing::new),
        scope: response.scope.or_else(|| scope.map(str::to_owned)),
    })
}

/// A host can implement this with its own sign-in or an existing credential
/// store. Check the requested TLS origin before returning any credential.
/// A rejection asks for a fresh credential, never another interactive prompt.
pub trait AccessTokenProvider: Send {
    fn access_token<'a>(
        &'a mut self,
        origin: &'a str,
        rejected: bool,
    ) -> Pin<Box<dyn Future<Output = Result<AccessToken, AuthError>> + Send + 'a>>;
}

/// A device authorization bound to one resource server. One owner refreshes
/// it, so a rotating refresh token cannot be redeemed twice concurrently.
pub struct DeviceCodeSession {
    client: DeviceCodeClient,
    origin: Url,
    grant: Grant,
    issued: Instant,
    rejected: bool,
}

impl DeviceCodeClient {
    /// Authorize and remember the result in memory only. The caller must
    /// configure the resource server explicitly, independently of the issuer.
    pub async fn sign_in(
        self,
        origin: &str,
        show: impl FnOnce(&SignIn),
    ) -> Result<DeviceCodeSession, AuthError> {
        let origin = resource(origin)?;
        let grant = self.authorize(show).await?;
        Ok(DeviceCodeSession {
            client: self,
            origin,
            grant,
            issued: Instant::now(),
            rejected: false,
        })
    }
}

impl DeviceCodeSession {
    /// The most recent grant, including any rotated refresh credential.
    pub fn grant(&self) -> &Grant {
        &self.grant
    }
}

impl AccessTokenProvider for DeviceCodeSession {
    fn access_token<'a>(
        &'a mut self,
        origin: &'a str,
        rejected: bool,
    ) -> Pin<Box<dyn Future<Output = Result<AccessToken, AuthError>> + Send + 'a>> {
        Box::pin(async move {
            if resource(origin)? != self.origin {
                return Err(AuthError::WrongOrigin);
            }
            let left = self
                .grant
                .expires_in
                .map(|duration| duration.saturating_sub(self.issued.elapsed()));
            let expires = left.is_some_and(|remaining| remaining.is_zero());
            let renew = left
                .zip(self.grant.expires_in)
                .is_some_and(|(remaining, duration)| {
                    remaining <= (duration / 10).min(Duration::from_secs(60))
                });
            self.rejected |= rejected;
            if self.rejected || expires || (renew && self.grant.refresh.is_some()) {
                let previous = self.grant.refresh.as_ref().ok_or(AuthError::SignedOut)?;
                let refreshed = self
                    .client
                    .refresh(previous, self.grant.scope.as_deref())
                    .await;
                match refreshed {
                    Ok(grant) => {
                        self.grant = grant;
                        self.issued = Instant::now();
                        self.rejected = false;
                    }
                    Err(AuthError::SignedOut) => {
                        self.grant.refresh = None;
                        self.rejected = true;
                        return Err(AuthError::SignedOut);
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(self.grant.access.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_bearers_reject_ambiguous_destinations_and_header_injection() {
        for bad in [
            "http://issuer.test/device",
            concat!("https://", "name:password@issuer.test/"),
            "https://issuer.test/#fragment",
            "https://issuer.test/\n",
            "file:///etc",
        ] {
            assert!(https(bad).is_err());
        }
        for bad in ["https://host.test/path", "https://host.test?query"] {
            assert!(resource(bad).is_err());
        }
        for bad in ["", "=", "x=y", "opaque token", "token\r\nX-Header: value"] {
            assert!(AccessToken::new(bad.into()).is_err());
        }
        assert!(AccessToken::new("a".repeat(MAX_TOKEN + 1)).is_err());
        let token = AccessToken::new("opaque_1.+/~==".into()).unwrap();
        assert!(!format!("{token:?}").contains("opaque"));
    }

    #[test]
    fn bearer_only_grants_preserve_omitted_refresh_fields_and_redact_debug() {
        let body = br#"{"access_token":"a-secret","token_type":"bearer","expires_in":300}"#;
        let first = grant(body, None, Some("read")).unwrap();
        assert!(first.refresh.is_none());
        let kept = grant(body, Some("previous-secret"), Some("read")).unwrap();
        assert_eq!(kept.scope.as_deref(), Some("read"));
        assert_eq!(kept.refresh.as_ref().unwrap().as_str(), "previous-secret");
        assert!(!format!("{kept:?}").contains("secret"));
        for bad in [
            r#"{"access_token":"a","token_type":"DPoP"}"#,
            r#"{"access_token":"a","token_type":"Bearer","refresh_token":""}"#,
            r#"{"access_token":"a","token_type":"Bearer","expires_in":0}"#,
            r#"{"access_token":"a","token_type":"Bearer","expires_in":18446744073709551615}"#,
            r#"{"access_token":"a","access_token":"b","token_type":"Bearer"}"#,
        ] {
            assert_eq!(
                grant(bad.as_bytes(), None, None).unwrap_err(),
                AuthError::InvalidResponse
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_denied_or_expired_token_without_refresh_requires_sign_in() {
        let client = DeviceCodeClient::new(
            "https://issuer.test/start",
            "https://issuer.test/token",
            "client",
        )
        .unwrap();
        let origin = "https://resource.test";
        for rejected in [true, false] {
            let mut session = DeviceCodeSession {
                client: client.clone(),
                origin: resource(origin).unwrap(),
                issued: Instant::now(),
                rejected: false,
                grant: grant(
                    br#"{"access_token":"test","token_type":"Bearer","expires_in":7}"#,
                    None,
                    None,
                )
                .unwrap(),
            };
            assert!(
                session
                    .access_token("https://resource.test:443", false)
                    .await
                    .is_ok()
            );
            if !rejected {
                tokio::time::advance(Duration::from_secs(7)).await;
            }
            assert_eq!(
                session.access_token(origin, rejected).await.unwrap_err(),
                AuthError::SignedOut
            );
            assert_eq!(
                session.access_token(origin, false).await.unwrap_err(),
                AuthError::SignedOut
            );
        }
    }
}
