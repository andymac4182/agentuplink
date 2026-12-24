//! The connector token: what T3 Code stores as `connectorToken` and hands to
//! its connector process as `TUNNEL_TOKEN`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Length of the connector secret.  It is also the ML-DSA-65 key seed.
pub const SECRET_LEN: usize = 32;

const PREFIX: &str = "t3ct1_";
const MAX_TOKEN_LEN: usize = 2048;

/// Everything a connector needs to find its server and prove who it is.
#[derive(Clone, Eq, PartialEq)]
pub struct ConnectorToken {
    /// The server's HTTPS origin, without a trailing slash.
    pub server: String,
    pub tunnel_id: Uuid,
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    s: String,
    t: Uuid,
    k: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectorTokenError;

impl fmt::Display for ConnectorTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not a T3 Connect connector token of this server")
    }
}

impl std::error::Error for ConnectorTokenError {}

impl fmt::Debug for ConnectorToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectorToken")
            .field("server", &self.server)
            .field("tunnel_id", &self.tunnel_id)
            .finish_non_exhaustive()
    }
}

impl ConnectorToken {
    #[must_use]
    pub fn encode(&self) -> String {
        let wire = Wire {
            s: self.server.clone(),
            t: self.tunnel_id,
            k: URL_SAFE_NO_PAD.encode(&self.secret[..]),
        };
        let json = serde_json::to_vec(&wire).unwrap_or_default();
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    /// # Errors
    /// Anything that is not a token this crate encoded, or one whose server is
    /// not an HTTPS origin.
    pub fn decode(text: &str) -> Result<Self, ConnectorTokenError> {
        let text = text.trim();
        if text.len() > MAX_TOKEN_LEN {
            return Err(ConnectorTokenError);
        }
        let encoded = text.strip_prefix(PREFIX).ok_or(ConnectorTokenError)?;
        let json = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| ConnectorTokenError)?;
        let wire: Wire = serde_json::from_slice(&json).map_err(|_| ConnectorTokenError)?;
        let secret = URL_SAFE_NO_PAD
            .decode(&wire.k)
            .ok()
            .and_then(|bytes| <[u8; SECRET_LEN]>::try_from(bytes).ok())
            .ok_or(ConnectorTokenError)?;
        let host = wire.s.strip_prefix("https://").ok_or(ConnectorTokenError)?;
        if host.is_empty() || host.contains(['/', '?', '#', '@']) || wire.t.is_nil() {
            return Err(ConnectorTokenError);
        }
        Ok(Self {
            server: wire.s,
            tunnel_id: wire.t,
            secret: Zeroizing::new(secret),
        })
    }
}

/// The local address a connector dials.  Only loopback is representable, so
/// neither a server nor a proof can point a connector at another machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "OriginWire", into = "OriginWire")]
pub struct LoopbackOrigin {
    address: IpAddr,
    port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OriginWire {
    local_http_host: String,
    local_http_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginError;

impl fmt::Display for OriginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the origin must be a loopback host and a port")
    }
}

impl std::error::Error for OriginError {}

impl LoopbackOrigin {
    /// Accept the three spellings T3 Connect accepts: `127.0.0.1`, `::1`
    /// (bracketed or not) and `localhost`.
    ///
    /// # Errors
    /// Any other host, or port zero.
    pub fn new(host: &str, port: u16) -> Result<Self, OriginError> {
        let host = host.trim().to_ascii_lowercase();
        let host = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(&host);
        let address = match host {
            "127.0.0.1" | "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
            "::1" => IpAddr::V6(Ipv6Addr::LOCALHOST),
            _ => return Err(OriginError),
        };
        if port == 0 {
            return Err(OriginError);
        }
        Ok(Self { address, port })
    }

    #[must_use]
    pub const fn socket_addr(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::new(self.address, self.port)
    }

    /// The origin as cloudflared's configuration spells it.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.socket_addr())
    }
}

impl TryFrom<OriginWire> for LoopbackOrigin {
    type Error = OriginError;

    fn try_from(wire: OriginWire) -> Result<Self, OriginError> {
        Self::new(&wire.local_http_host, wire.local_http_port)
    }
}

impl From<LoopbackOrigin> for OriginWire {
    fn from(origin: LoopbackOrigin) -> Self {
        Self {
            local_http_host: origin.address.to_string(),
            local_http_port: origin.port,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> ConnectorToken {
        ConnectorToken {
            server: "https://connect.example.test".into(),
            tunnel_id: Uuid::from_u128(7),
            secret: Zeroizing::new([9; SECRET_LEN]),
        }
    }

    #[test]
    fn a_token_round_trips_and_hides_its_secret() {
        let token = token();
        let text = token.encode();
        assert_eq!(ConnectorToken::decode(&text), Ok(token.clone()));
        let debug = format!("{token:?}");
        assert!(!debug.contains("secret: ["), "{debug}");
    }

    #[test]
    fn foreign_and_insecure_tokens_are_refused() {
        // A cloudflared token is base64 of a JSON object with other members.
        assert!(ConnectorToken::decode("eyJhIjoiYiIsInQiOiJjIiwicyI6ImQifQ").is_err());
        for server in [
            "http://a.test",
            "https://",
            "https://a.test/x",
            "https://u@a.test",
        ] {
            let mut bad = token();
            bad.server = server.into();
            assert!(ConnectorToken::decode(&bad.encode()).is_err(), "{server}");
        }
    }

    #[test]
    fn only_loopback_origins_exist() {
        assert_eq!(
            LoopbackOrigin::new("[::1]", 3773).expect("v6").url(),
            "http://[::1]:3773"
        );
        assert_eq!(
            LoopbackOrigin::new("LocalHost", 80).expect("name").url(),
            "http://127.0.0.1:80"
        );
        for host in ["0.0.0.0", "10.0.0.1", "127.0.0.2", "example.com", ""] {
            assert!(LoopbackOrigin::new(host, 80).is_err(), "{host}");
        }
        assert!(LoopbackOrigin::new("127.0.0.1", 0).is_err());
        let json = r#"{"localHttpHost":"169.254.169.254","localHttpPort":80}"#;
        assert!(serde_json::from_str::<LoopbackOrigin>(json).is_err());
    }
}
