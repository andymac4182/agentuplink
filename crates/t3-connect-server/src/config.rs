//! The operator's TOML file.

use std::{fmt, net::SocketAddr, path::PathBuf};

use serde::Deserialize;
use t3_connect_core::jwt::normalize_issuer;
use url::Url;

use crate::tunnels::MAX_TUNNELS_PER_USER;

/// The audience T3 Code's clients ask their identity provider for.
const T3_CODE_AUDIENCE: &str = "t3-code-relay";

#[derive(Debug)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError(message.into())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The server's own origin, `https://connect.example.com`: what T3 Code
    /// calls the relay URL.
    pub relay_url: String,
    /// Each tunnel is `t3-<key>.<tunnel_domain>`.
    pub tunnel_domain: String,
    /// Holds the signing key, the device authority and the connector secret.
    pub state_dir: PathBuf,
    #[serde(default = "default_max_tunnels")]
    pub max_tunnels_per_user: u32,
    pub listen: ListenConfig,
    pub redis: RedisConfig,
    pub identity: IdentityConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    pub address: SocketAddr,
    /// Both or neither.  Without them the listener speaks plain HTTP and a
    /// TLS terminator must stand in front of it.
    pub tls_cert_chain: Option<PathBuf>,
    pub tls_private_key: Option<PathBuf>,
    /// The header whose last value the terminator sets to the client's
    /// address.  Only for a listener nothing but the terminator can reach.
    pub client_ip_header: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    /// `redis://` or `rediss://`.  `T3_CONNECT_REDIS_URL` replaces it, so a
    /// password need not be in the file.
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub root_ca: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// Lets the relay catalog follow a restart of a Redis that lost nothing.
    /// Needs `appendonly yes` and `appendfsync always`.
    pub restart_continuity_seconds: Option<u64>,
}

impl fmt::Debug for RedisConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisConfig")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// The identity provider's issuer, for Clerk its Frontend API URL.
    pub issuer: String,
    /// Defaults to `<issuer>/.well-known/jwks.json`.
    pub jwks_url: Option<String>,
    /// PEM trusted in place of the public CAs, for a private provider.
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_audience")]
    pub audience: String,
    /// OAuth clients whose access tokens are accepted, the T3 Code CLI's.
    /// Empty accepts none.
    #[serde(default)]
    pub oauth_client_ids: Vec<String>,
    /// A Clerk secret key.  Lets the server check opaque Clerk tokens and
    /// look up the verified addresses of users not listed here.
    pub clerk_secret_key_file: Option<PathBuf>,
    /// Accept every account the identity provider signs in.
    #[serde(default)]
    pub allow_any_user: bool,
    #[serde(default, rename = "user")]
    pub users: Vec<UserConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// The token's `sub`.
    pub subject: String,
    /// Addresses a machine may name to ask this user for approval.
    #[serde(default)]
    pub emails: Vec<String>,
}

fn default_max_tunnels() -> u32 {
    16
}

fn default_namespace() -> String {
    "t3-connect".to_owned()
}

fn default_audience() -> String {
    T3_CODE_AUDIENCE.to_owned()
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        // The message can quote a line of the file, which may hold a URL
        // with a password.
        let mut config: Self = toml::from_str(text).map_err(|error| {
            let at = error.span().map_or(0, |span| {
                text.as_bytes()[..span.start.min(text.len())]
                    .iter()
                    .filter(|byte| **byte == b'\n')
                    .count()
                    + 1
            });
            invalid(format!("line {at}: {}", error.message()))
        })?;
        config.normalize()?;
        Ok(config)
    }

    fn normalize(&mut self) -> Result<(), ConfigError> {
        self.relay_url = https_origin(&self.relay_url, "relay_url")?;
        self.tunnel_domain = self.tunnel_domain.trim_end_matches('.').to_lowercase();
        let labels_are_valid = self.tunnel_domain.contains('.')
            && self.tunnel_domain.len() <= 200
            && self.tunnel_domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
        if !labels_are_valid {
            return Err(invalid("tunnel_domain must be a domain name"));
        }
        let most = u32::try_from(MAX_TUNNELS_PER_USER).unwrap_or(u32::MAX);
        if !(1..=most).contains(&self.max_tunnels_per_user) {
            return Err(invalid(format!("max_tunnels_per_user must be 1 to {most}")));
        }
        if self.listen.tls_cert_chain.is_some() != self.listen.tls_private_key.is_some() {
            return Err(invalid(
                "listen.tls_cert_chain and listen.tls_private_key go together",
            ));
        }
        if self.listen.tls_cert_chain.is_some() && self.listen.client_ip_header.is_some() {
            return Err(invalid(
                "listen.client_ip_header is for a listener behind a TLS terminator",
            ));
        }
        if let Some(header) = &mut self.listen.client_ip_header {
            header.make_ascii_lowercase();
            http::HeaderName::try_from(header.as_str())
                .map_err(|_| invalid("listen.client_ip_header is not a header name"))?;
        }
        if self.redis.client_cert.is_some() != self.redis.client_key.is_some() {
            return Err(invalid(
                "redis.client_cert and redis.client_key go together",
            ));
        }
        self.identity.issuer = normalize_issuer(&self.identity.issuer);
        let issuer = Url::parse(&self.identity.issuer)
            .map_err(|_| invalid("identity.issuer must be a URL"))?;
        let jwks = match &self.identity.jwks_url {
            Some(url) => Url::parse(url).map_err(|_| invalid("identity.jwks_url must be a URL"))?,
            None => Url::parse(&format!("{}/.well-known/jwks.json", self.identity.issuer))
                .map_err(|_| invalid("identity.issuer must be a URL"))?,
        };
        if issuer.scheme() != "https" || jwks.scheme() != "https" {
            return Err(invalid("the identity provider must be reached by https"));
        }
        self.identity.jwks_url = Some(jwks.into());
        if self.identity.audience.is_empty() {
            return Err(invalid("identity.audience must not be empty"));
        }
        if self.identity.users.is_empty() && !self.identity.allow_any_user {
            return Err(invalid(
                "list who may use this server as [[identity.user]], or set identity.allow_any_user",
            ));
        }
        Ok(())
    }

    /// The host name of [`Self::relay_url`].
    pub(crate) fn relay_host(&self) -> String {
        Url::parse(&self.relay_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default()
    }
}

/// `https://host[:port]` and nothing else.
fn https_origin(value: &str, what: &str) -> Result<String, ConfigError> {
    let refused = || invalid(format!("{what} must be an https origin without a path"));
    let url = Url::parse(value.trim()).map_err(|_| refused())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(refused());
    }
    Ok(normalize_issuer(url.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
relay_url = "https://connect.example.com/"
tunnel_domain = "Connect.example.com."
state_dir = "/var/lib/t3-connect"
[listen]
address = "127.0.0.1:8443"
[redis]
url = "redis://127.0.0.1/"
[identity]
issuer = "https://clerk.example.com/"
[[identity.user]]
subject = "user_1"
"#;

    #[test]
    fn origins_and_domains_are_normalised() {
        let config = Config::parse(GOOD).unwrap();
        assert_eq!(config.relay_url, "https://connect.example.com");
        assert_eq!(config.tunnel_domain, "connect.example.com");
        assert_eq!(config.relay_host(), "connect.example.com");
        assert_eq!(config.identity.audience, "t3-code-relay");
        assert_eq!(
            config.identity.jwks_url.as_deref(),
            Some("https://clerk.example.com/.well-known/jwks.json")
        );
    }

    #[test]
    fn unsafe_or_ambiguous_files_are_refused() {
        for (from, to) in [
            ("https://connect.example.com/", "http://connect.example.com"),
            (
                "https://connect.example.com/",
                "https://connect.example.com/relay",
            ),
            ("Connect.example.com.", "localhost"),
            ("https://clerk.example.com/", "http://clerk.example.com"),
            ("[[identity.user]]\nsubject = \"user_1\"", ""),
            ("state_dir", "unknown = 1\nstate_dir"),
            (
                "address = \"127.0.0.1:8443\"",
                "address = \"127.0.0.1:8443\"\ntls_cert_chain = \"c\"",
            ),
        ] {
            assert!(GOOD.contains(from), "{from}");
            assert!(Config::parse(&GOOD.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn an_error_does_not_repeat_the_file() {
        // Split so the source holds no URL password for a secret scan to report.
        let url = concat!("url = redis://", ":secret@h");
        let file = GOOD.replace("url = \"redis://127.0.0.1/\"", url);
        let error = Config::parse(&file).unwrap_err().to_string();
        assert!(!error.contains("secret"), "{error}");
    }
}
