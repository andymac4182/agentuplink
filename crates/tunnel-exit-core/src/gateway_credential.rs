//! Per-handshake credentials for a trusted TLS-terminating gateway.
//!
//! A gateway credential is independent of the device's mTLS certificate,
//! WebSocket key proof, and data attachment ticket. The client sends it only
//! on the configured WSS control or data path, in its own fixed header.

use std::{fmt, future::Future, pin::Pin, time::SystemTime};

use http::HeaderValue;

/// Header used for a gateway's short-lived service or staff credential.
///
/// `Authorization` remains reserved for the relay's one-shot data attachment
/// ticket, so a gateway credential can never replace or duplicate it.
pub const GATEWAY_CREDENTIAL_HEADER: &str = "x-agent-uplink-gateway-credential";

/// Response header a gateway uses to mark its own explicit credential denial.
///
/// A relay can independently return `401` or `403` for device authentication,
/// so those statuses alone are not evidence that the gateway rejected this
/// credential.
pub const GATEWAY_CREDENTIAL_DENIAL_HEADER: &str = "x-agent-uplink-gateway-credential-denial";

/// Exact marker value required on a gateway-generated `401` or `403`.
pub const GATEWAY_CREDENTIAL_DENIAL_VALUE: &str = "rejected";

/// Which device WebSocket is about to be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewaySocketRole {
    /// The control WebSocket that carries HELLO/WELCOME.
    Control,
    /// The data WebSocket that carries an attachment ticket.
    Data,
}

/// Exact configured WSS target for which a fresh credential is requested.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayHandshakeRequest {
    origin: String,
    path: String,
    role: GatewaySocketRole,
}

impl GatewayHandshakeRequest {
    /// Construct a request context. Production contexts are made by the
    /// configured WebSocket dialer after it has checked origin and path.
    #[must_use]
    pub fn new(origin: String, path: String, role: GatewaySocketRole) -> Self {
        Self { origin, path, role }
    }

    /// The normalized configured WSS origin, including a non-default port.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The exact device socket path (`/control` or `/data`).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The socket role, so a host can issue a path-specific value.
    #[must_use]
    pub fn role(&self) -> GatewaySocketRole {
        self.role
    }
}

/// Errors a credential provider can return without retaining provider details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayCredentialError {
    /// The source is temporarily unavailable or has no current credential.
    Unavailable,
    /// The source returned a malformed or unsafe value.
    Invalid,
}

impl fmt::Display for GatewayCredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "gateway credential source is unavailable",
            Self::Invalid => "gateway credential is invalid",
        })
    }
}

impl std::error::Error for GatewayCredentialError {}

/// One expiring gateway value. The header name is fixed by this crate.
pub struct GatewayCredential {
    value: HeaderValue,
    expires_at: SystemTime,
}

impl GatewayCredential {
    /// Create a credential value expiring at `expires_at`.
    ///
    /// Values are limited to printable ASCII, may contain at most one
    /// interior space for schemes such as `Bearer`, and cannot contain comma
    /// list syntax, control bytes, or surrounding whitespace.
    pub fn new(
        value: impl AsRef<str>,
        expires_at: SystemTime,
    ) -> Result<Self, GatewayCredentialError> {
        let value = value.as_ref();
        let bytes = value.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 4096
            || value.trim() != value
            || value.contains(',')
            || value.matches(' ').count() > 1
            || !bytes.iter().all(|byte| matches!(byte, b' '..=b'~'))
        {
            return Err(GatewayCredentialError::Invalid);
        }
        let mut value =
            HeaderValue::from_str(value).map_err(|_| GatewayCredentialError::Invalid)?;
        value.set_sensitive(true);
        Ok(Self { value, expires_at })
    }

    /// The credential's absolute expiry.
    #[must_use]
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    pub(crate) fn is_valid_through(&self, deadline: SystemTime) -> bool {
        self.expires_at >= deadline
    }

    pub(crate) fn header_value(&self) -> HeaderValue {
        self.value.clone()
    }
}

impl fmt::Debug for GatewayCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayCredential")
            .field("value", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Boxed future returned by a host-provided credential callback.
pub type GatewayCredentialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<GatewayCredential, GatewayCredentialError>> + Send + 'a>>;

/// Host-owned source that issues a fresh value for every device WebSocket.
pub trait GatewayCredentialProvider: Send + Sync {
    /// Issue a credential for one exact, configured device socket handshake.
    fn issue(&self, request: GatewayHandshakeRequest) -> GatewayCredentialFuture<'_>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_debug_is_redacted_and_values_are_unambiguous() {
        let expires_at = SystemTime::now() + std::time::Duration::from_secs(30);
        let credential =
            GatewayCredential::new("Bearer synthetic-token", expires_at).expect("safe credential");
        let debug = format!("{credential:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("synthetic-token"));

        for invalid in [
            "",
            " token",
            "token ",
            "Bearer one,two",
            "Bearer\ttoken",
            "x\r\ny",
        ] {
            assert!(
                GatewayCredential::new(invalid, expires_at).is_err(),
                "accepted an unsafe or ambiguous value"
            );
        }
    }
}
