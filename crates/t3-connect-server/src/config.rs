//! The `[t3_connect]` table of a relay's configuration.

use std::{fmt, net::SocketAddr, path::PathBuf};

use serde::Deserialize;

/// The name connectors open their sessions at, for every tenant: a device
/// proves its key to a name the relay knows from its configuration.
const RELAY_LABEL: &str = "relay";
/// A tunnel's DNS label starts with this, and a tenant's must not.
pub(crate) const TUNNEL_PREFIX: &str = "t3-";
const HTTPS: u16 = 443;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError(pub &'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Everything has a name one label below it: `<tenant>.<domain>`,
    /// `t3-<tunnel>.<domain>` and `relay.<domain>`.
    pub domain: String,
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// The port clients use, when a forwarder changes it.
    #[serde(default = "default_public_port")]
    pub public_port: u16,
    /// Both or neither.  Without them the listener speaks plain HTTP and a
    /// TLS terminator must stand in front of it.
    pub tls_cert_chain: Option<PathBuf>,
    pub tls_private_key: Option<PathBuf>,
    /// The header whose last value the terminator sets to the client's
    /// address.  Only for a listener nothing but the terminator can reach.
    pub client_ip_header: Option<String>,
    /// Holds the root secret and the device authority.
    pub state_dir: PathBuf,
    /// Holds the files that tenants name.  Defaults to `secrets` in
    /// `state_dir`.
    pub secrets_dir: Option<PathBuf>,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], HTTPS))
}

const fn default_public_port() -> u16 {
    HTTPS
}

/// Lower-case letters, digits and inner hyphens.
pub(crate) fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether a tenant may have this label.
pub(crate) fn is_tenant_label(label: &str) -> bool {
    is_label(label) && label != RELAY_LABEL && !label.starts_with(TUNNEL_PREFIX)
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.domain.len() > 180
            || !self.domain.contains('.')
            || !self.domain.split('.').all(is_label)
        {
            return Err(ConfigError(
                "t3_connect.domain must be a lower-case domain name",
            ));
        }
        if self.public_port == 0 {
            return Err(ConfigError("t3_connect.public_port must not be 0"));
        }
        if self.tls_cert_chain.is_some() != self.tls_private_key.is_some() {
            return Err(ConfigError(
                "t3_connect.tls_cert_chain and t3_connect.tls_private_key go together",
            ));
        }
        if let Some(header) = &self.client_ip_header {
            if self.tls_cert_chain.is_some() {
                return Err(ConfigError(
                    "t3_connect.client_ip_header is for a listener behind a TLS terminator",
                ));
            }
            if http::HeaderName::from_lowercase(header.as_bytes()).is_err() {
                return Err(ConfigError(
                    "t3_connect.client_ip_header must be a lower-case header name",
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn secrets_dir(&self) -> PathBuf {
        self.secrets_dir
            .clone()
            .unwrap_or_else(|| self.state_dir.join("secrets"))
    }

    /// The name device keys are proven to.
    #[must_use]
    pub fn relay_host(&self) -> String {
        format!("{RELAY_LABEL}.{}", self.domain)
    }

    fn authority(&self, host: &str) -> String {
        if self.public_port == HTTPS {
            host.to_owned()
        } else {
            format!("{host}:{}", self.public_port)
        }
    }

    /// Where connectors open their sessions.
    pub(crate) fn control_url(&self) -> String {
        format!(
            "wss://{}{}",
            self.authority(&self.relay_host()),
            crate::tunnels::CONTROL_PATH
        )
    }

    /// The origin of a name below the domain, `https://home.t3.example.com`.
    pub(crate) fn origin(&self, label: &str) -> String {
        format!(
            "https://{}",
            self.authority(&format!("{label}.{}", self.domain))
        )
    }

    /// The label of a name one below the domain.
    pub(crate) fn label_of<'a>(&self, host: &'a str) -> Option<&'a str> {
        host.strip_suffix(self.domain.as_str())?
            .strip_suffix('.')
            .filter(|label| !label.contains('.'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> ServiceConfig {
        toml::from_str(&format!(
            "domain = \"t3.example.com\"\nstate_dir = \"/s\"\n{extra}"
        ))
        .unwrap()
    }

    #[test]
    fn a_domain_and_a_directory_are_enough() {
        let config = config("");
        config.validate().unwrap();
        assert_eq!(config.origin("home"), "https://home.t3.example.com");
        assert_eq!(config.label_of("home.t3.example.com"), Some("home"));
        for foreign in [
            "t3.example.com",
            "a.home.t3.example.com",
            "home.example.com",
        ] {
            assert_eq!(config.label_of(foreign), None, "{foreign}");
        }
    }

    #[test]
    fn half_a_setting_is_refused() {
        for extra in [
            "tls_cert_chain = \"/c\"",
            "tls_cert_chain = \"/c\"\ntls_private_key = \"/k\"\nclient_ip_header = \"x-ip\"",
            "client_ip_header = \"X-Ip\"",
            "public_port = 0",
        ] {
            assert!(config(extra).validate().is_err(), "{extra}");
        }
    }

    #[test]
    fn a_tenant_cannot_take_a_name_that_is_not_a_tenants() {
        assert!(is_tenant_label("home"));
        for label in ["relay", "t3-0000", "Home", "a.b", "-a", ""] {
            assert!(!is_tenant_label(label), "{label}");
        }
    }
}
