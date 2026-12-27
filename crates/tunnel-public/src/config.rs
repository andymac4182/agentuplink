//! The `[public]` table of a relay's configuration.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;

use crate::{returning::Returning, share::DEFAULT_STREAMS};

/// The name connectors open their sessions at, for every tenant: a device
/// proves its key to a name the relay knows from its configuration.
const RELAY_LABEL: &str = "relay";
/// What a distribution in front calls the relay itself (deploy/aws).
const ORIGIN_LABEL: &str = "t3-origin";
/// Between an address's name and its tenant's label in one DNS label.
const SEPARATOR: &str = "--";
/// Leaves room for the longest name of an address in the same DNS label.
const MAX_TENANT_LABEL: usize = 63 - SEPARATOR.len() - tunnel_catalog::MAX_ADDRESS_NAME;
const HTTPS: u16 = 443;
const MAX_STREAMS: usize = 65_536;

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
    /// `<name>--<tenant>.<domain>` and `relay.<domain>`.
    pub domain: String,
    /// The host name connectors open their sessions at, instead of
    /// `relay.<domain>`.  For servers that share a domain, where something in
    /// front sends each tenant's names to the one that has it.
    pub relay_name: Option<String>,
    /// Gives the addresses of a tenant a level of their own,
    /// `<name>.<tenant>.<domain>`, which one wildcard covers.  Those of the
    /// other form go on working.
    #[serde(default)]
    pub nested_addresses: bool,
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
    /// A CloudFront distribution in front of a listener that has TLS.
    pub cloudfront: Option<CloudFront>,
    /// How requests reach the services behind public addresses.
    #[serde(default)]
    pub http_forward: HttpForward,
    /// Lets owners connect through their devices.  Off without the table.
    pub connect: Option<Connect>,
    /// The machine manager beside this relay (docs/cloud-machines.md).
    pub machines: Option<Machines>,
    /// How many streams all public addresses may have open at once.  A
    /// WebSocket is one for as long as it lasts.  Left out, one for each
    /// device the relay has room for, and never fewer than 512.
    #[serde(default)]
    pub max_streams: Option<usize>,
    /// Holds the root secret and the device authority.
    pub state_dir: PathBuf,
    /// Holds the files that tenants name.  Defaults to `secrets` in
    /// `state_dir`.
    pub secrets_dir: Option<PathBuf>,
}

/// `[public.cloudfront]`: only a distribution that holds this client key
/// gets an answer.  The keys are those of the relay's own `[cloudfront]`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CloudFront {
    /// PEM CA bundle for the client certificate CloudFront presents.
    pub origin_client_ca: PathBuf,
    /// SHA-256 of that certificate's DER `SubjectPublicKeyInfo`, in
    /// lower-case hex.  A second one is for changing the key.
    pub origin_client_spki_sha256: Vec<String>,
}

impl CloudFront {
    fn validate(&self) -> Result<(), ConfigError> {
        let pins = &self.origin_client_spki_sha256;
        let is_pin = |pin: &String| {
            pin.len() == 64
                && pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !(1..=2).contains(&pins.len()) || pins.first() == pins.get(1) || !pins.iter().all(is_pin)
        {
            return Err(ConfigError(
                "public.cloudfront.origin_client_spki_sha256 requires one or two distinct SHA-256 pins in lower-case hex",
            ));
        }
        if self.origin_client_ca.as_os_str().is_empty() {
            return Err(ConfigError(
                "public.cloudfront.origin_client_ca must name a CA bundle",
            ));
        }
        Ok(())
    }
}

/// `[public.machines]`: the machine manager of this relay's cluster.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Machines {
    /// The secret that the manager and every relay have.
    pub secret_file: PathBuf,
    /// Where the manager listens: on this computer, or in its private
    /// network, because the secret goes there in the clear.  Without it a
    /// machine can join, and no app can ask for one.
    pub manager: Option<SocketAddr>,
    /// Check that T3 Code answers through the tunnel before asking a cloud
    /// machine for a credential. This is local to the relay.
    #[serde(default)]
    pub wait_for_ready: bool,
}

impl Machines {
    fn validate(&self) -> Result<(), ConfigError> {
        let is_private = |address: &SocketAddr| match address.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
        };
        if self.manager.as_ref().is_none_or(is_private) {
            Ok(())
        } else {
            Err(ConfigError(
                "public.machines.manager must be a loopback or private address",
            ))
        }
    }
}

/// `[public.http_forward]`: how a request reaches the service behind a public
/// address.  The relay's own `[http_forward]` is for its consumer listener.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HttpForward {
    /// How long a device may take to open a connection to its service.
    pub open_timeout_seconds: u64,
    /// How long a connection to a service is kept for the next request.
    pub idle_timeout_seconds: u64,
    /// How many of them are kept for one device.  With 0 every request has a
    /// connection of its own.
    pub idle_connections: usize,
    /// How long after a device left, or the relay started, the opening of a
    /// WebSocket waits for the device to come back ([`crate::returning`]).
    /// With 0 it is refused at once.
    pub device_return_seconds: u64,
}

impl Default for HttpForward {
    fn default() -> Self {
        Self {
            // The device's own dial gives up at five seconds and says so.
            open_timeout_seconds: 7,
            // Below the five seconds after which Node closes an idle one.
            idle_timeout_seconds: 4,
            idle_connections: 8,
            device_return_seconds: 0,
        }
    }
}

impl HttpForward {
    const OPEN_TIMEOUT: RangeInclusive<u64> = 1..=60;
    const IDLE_TIMEOUT: RangeInclusive<u64> = 1..=300;
    /// What requests leave of the streams a device takes.
    const IDLE_CONNECTIONS: RangeInclusive<usize> = 0..=16;
    /// An app gives its connection up after about as long.
    pub(crate) const DEVICE_RETURN: RangeInclusive<u64> = 0..=10;

    fn validate(&self) -> Result<(), ConfigError> {
        if !Self::OPEN_TIMEOUT.contains(&self.open_timeout_seconds) {
            return Err(ConfigError(
                "public.http_forward.open_timeout_seconds must be 1..=60",
            ));
        }
        if !Self::IDLE_TIMEOUT.contains(&self.idle_timeout_seconds) {
            return Err(ConfigError(
                "public.http_forward.idle_timeout_seconds must be 1..=300",
            ));
        }
        if !Self::IDLE_CONNECTIONS.contains(&self.idle_connections) {
            return Err(ConfigError(
                "public.http_forward.idle_connections must be 0..=16",
            ));
        }
        if !Self::DEVICE_RETURN.contains(&self.device_return_seconds) {
            return Err(ConfigError(
                "public.http_forward.device_return_seconds must be 0..=10",
            ));
        }
        Ok(())
    }

    pub(crate) fn open_timeout(&self) -> Duration {
        Duration::from_secs(self.open_timeout_seconds)
    }

    pub(crate) fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_seconds)
    }

    /// `None` when nothing waits for a device.
    #[must_use]
    pub fn returning(&self, max_devices: usize) -> Option<Arc<Returning>> {
        Returning::new(Duration::from_secs(self.device_return_seconds), max_devices)
    }
}

/// `[public.connect]`: HTTP CONNECT to a device (docs/connect.md).  With the
/// table, a WebSocket and an upgrade at a device's own address can carry a
/// connection, and the listener takes CONNECT if it ends TLS itself.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Connect {
    /// A listener for CONNECT alone, over HTTP/1.1 and HTTP/2, with the
    /// certificate of the public one.  For a relay behind something that does
    /// not pass CONNECT on, such as CloudFront.
    pub bind: Option<SocketAddr>,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], HTTPS))
}

const fn default_public_port() -> u16 {
    HTTPS
}

/// Lower-case letters, digits and inner hyphens.
pub fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether a tenant may have this label.
pub fn is_tenant_label(label: &str) -> bool {
    is_label(label)
        && !matches!(label, RELAY_LABEL | ORIGIN_LABEL)
        && label.len() <= MAX_TENANT_LABEL
        && !label.contains(SEPARATOR)
}

/// Whose a host name is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Place<'a> {
    Tenant(&'a str),
    Address { name: &'a str, tenant: &'a str },
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.domain.len() > 180
            || !self.domain.contains('.')
            || !self.domain.split('.').all(is_label)
        {
            return Err(ConfigError(
                "public.domain must be a lower-case domain name",
            ));
        }
        if self.public_port == 0 {
            return Err(ConfigError("public.public_port must not be 0"));
        }
        if self.tls_cert_chain.is_some() != self.tls_private_key.is_some() {
            return Err(ConfigError(
                "public.tls_cert_chain and public.tls_private_key go together",
            ));
        }
        if let Some(cloudfront) = &self.cloudfront {
            if self.tls_cert_chain.is_none() || self.client_ip_header.is_some() {
                return Err(ConfigError(
                    "public.cloudfront needs public.tls_cert_chain and goes without client_ip_header",
                ));
            }
            cloudfront.validate()?;
        }
        self.http_forward.validate()?;
        if let Some(name) = &self.relay_name {
            if name.len() > 253 || !name.contains('.') || !name.split('.').all(is_label) {
                return Err(ConfigError(
                    "public.relay_name must be a lower-case host name",
                ));
            }
            if !matches!(self.place(name), None | Some(Place::Tenant(RELAY_LABEL))) {
                return Err(ConfigError(
                    "public.relay_name must not be a name that a tenant could have",
                ));
            }
        }
        if self.connect.is_some_and(|it| it.bind.is_some()) && self.tls_cert_chain.is_none() {
            return Err(ConfigError(
                "public.connect.bind needs public.tls_cert_chain: the device is named in TLS",
            ));
        }
        if let Some(machines) = &self.machines {
            machines.validate()?;
        }
        if self
            .max_streams
            .is_some_and(|streams| !(DEFAULT_STREAMS..=MAX_STREAMS).contains(&streams))
        {
            return Err(ConfigError("public.max_streams must be 512..=65536"));
        }
        if let Some(header) = &self.client_ip_header {
            if self.tls_cert_chain.is_some() {
                return Err(ConfigError(
                    "public.client_ip_header is for a listener behind a TLS terminator",
                ));
            }
            if http::HeaderName::from_lowercase(header.as_bytes()).is_err() {
                return Err(ConfigError(
                    "public.client_ip_header must be a lower-case header name",
                ));
            }
        }
        Ok(())
    }

    /// The connections that the listeners hold at once, besides those of
    /// connectors that have proved their key.
    #[must_use]
    pub fn max_connections(&self) -> usize {
        let to_connect = self.connect.is_some_and(|connect| connect.bind.is_some());
        crate::service::MAX_CONNECTIONS * (1 + usize::from(to_connect))
    }

    /// The streams a relay with room for `max_devices` admits here.
    #[must_use]
    pub fn max_streams(&self, max_devices: usize) -> usize {
        self.max_streams
            .unwrap_or_else(|| max_devices.clamp(DEFAULT_STREAMS, MAX_STREAMS))
    }

    /// The header whose last value is the client's address, if a proxy stands
    /// in front that nobody can go round.
    ///
    /// CloudFront appends the address of the viewer's own connection to
    /// `X-Forwarded-For`, whatever the viewer wrote there and whichever
    /// headers its policy forwards.  `CloudFront-Viewer-Address` is only there
    /// if the policy names it; without that it would be the viewer's word.
    pub(crate) fn address_header(&self) -> Option<&str> {
        if self.cloudfront.is_some() {
            Some("x-forwarded-for")
        } else {
            self.client_ip_header.as_deref()
        }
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
        self.relay_name
            .clone()
            .unwrap_or_else(|| format!("{RELAY_LABEL}.{}", self.domain))
    }

    fn authority(&self, host: &str) -> String {
        if self.public_port == HTTPS {
            host.to_owned()
        } else {
            format!("{host}:{}", self.public_port)
        }
    }

    /// Where connectors open their sessions.
    pub fn control_url(&self) -> String {
        format!(
            "wss://{}{}",
            self.authority(&self.relay_host()),
            crate::tunnels::CONTROL_PATH
        )
    }

    /// The origin of a name below the domain, `https://home.t3.example.com`.
    pub fn origin(&self, label: &str) -> String {
        format!(
            "https://{}",
            self.authority(&format!("{label}.{}", self.domain))
        )
    }

    /// What stands before the domain in the host name of an address.
    #[must_use]
    pub fn address_label(&self, name: &str, tenant: &str) -> String {
        let between = if self.nested_addresses {
            "."
        } else {
            SEPARATOR
        };
        format!("{name}{between}{tenant}")
    }

    /// Whose a host name below the domain is.
    #[must_use]
    pub fn place<'a>(&self, host: &'a str) -> Option<Place<'a>> {
        let label = host.strip_suffix(self.domain.as_str())?.strip_suffix('.')?;
        if let Some((name, tenant)) = label.split_once('.') {
            return (self.nested_addresses && !tenant.contains('.'))
                .then_some(Place::Address { name, tenant });
        }
        Some(match label.split_once(SEPARATOR) {
            Some((name, tenant)) => Place::Address { name, tenant },
            None => Place::Tenant(label),
        })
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
    fn waiting_for_a_cloud_machine_is_opt_in() {
        let table = "[machines]\nsecret_file = '/s/machines'";
        assert!(!config(table).machines.unwrap().wait_for_ready);
        assert!(
            config(&format!("{table}\nwait_for_ready = true"))
                .machines
                .unwrap()
                .wait_for_ready
        );
    }

    #[test]
    fn a_domain_and_a_directory_are_enough() {
        let config = config("");
        config.validate().unwrap();
        assert_eq!(config.origin("home"), "https://home.t3.example.com");
        assert_eq!(config.relay_host(), "relay.t3.example.com");
        let home = Some(Place::Tenant("home"));
        assert_eq!(config.place("home.t3.example.com"), home);
        for foreign in [
            "t3.example.com",
            "a.home.t3.example.com",
            "home.example.com",
        ] {
            assert_eq!(config.place(foreign), None, "{foreign}");
        }
    }

    /// How host names were read before a domain could be shared.  With both
    /// settings off nothing may have changed, for odd names too.
    fn read_before<'a>(domain: &str, host: &'a str) -> Option<Place<'a>> {
        let label = host
            .strip_suffix(domain)?
            .strip_suffix('.')
            .filter(|label| !label.contains('.'))?;
        Some(match label.split_once(SEPARATOR) {
            Some((name, tenant)) => Place::Address { name, tenant },
            None => Place::Tenant(label),
        })
    }

    #[test]
    fn with_both_settings_off_every_name_is_read_as_before() {
        const ENDS: [&str; 9] = [
            "",
            ".",
            ".t3.example.com",
            "t3.example.com",
            ".t3.example.com.",
            ".T3.example.com",
            "..t3.example.com",
            ".t3.example.com.t3.example.com",
            ".example.com",
        ];
        let off = config("");
        assert_eq!(off.relay_host(), "relay.t3.example.com");
        assert_eq!(off.address_label("app", "home"), "app--home");
        let alphabet = ['a', 'B', '-', '.', '\u{e9}'];
        let (mut starts, mut names) = (vec![String::new()], 0);
        for length in 0..=6 {
            for start in &starts {
                assert_eq!(start.chars().count(), length);
                for end in ENDS {
                    let host = format!("{start}{end}");
                    assert_eq!(off.place(&host), read_before(&off.domain, &host), "{host}");
                    names += 1;
                }
            }
            starts = starts
                .iter()
                .flat_map(|start| alphabet.map(|next| format!("{start}{next}")))
                .collect();
        }
        assert_eq!(names, 175_779);
        for host in [
            "xn--home",
            "a--b--c",
            "--home",
            "app--",
            "a:443",
            "relay",
            "127.0.0.1",
        ] {
            let host = format!("{host}.t3.example.com");
            assert_eq!(off.place(&host), read_before(&off.domain, &host), "{host}");
        }
    }

    #[test]
    fn an_address_has_one_form_and_is_known_by_the_other() {
        let app = Some(Place::Address {
            name: "app",
            tenant: "home",
        });
        let joined = config("");
        assert_eq!(joined.address_label("app", "home"), "app--home");
        assert_eq!(joined.place("app--home.t3.example.com"), app);
        assert_eq!(joined.place("app.home.t3.example.com"), None);
        let nested = config("nested_addresses = true");
        assert_eq!(nested.address_label("app", "home"), "app.home");
        assert_eq!(nested.place("app--home.t3.example.com"), app);
        assert_eq!(nested.place("app.home.t3.example.com"), app);
        assert_eq!(nested.place("a.app.home.t3.example.com"), None);
        let home = Some(Place::Tenant("home"));
        assert_eq!(nested.place("home.t3.example.com"), home);
    }

    #[test]
    fn connectors_may_have_a_name_that_is_no_tenants() {
        for name in [
            "relay.t3.example.com",
            "relay.syd1.t3.example.com",
            "syd1.example.net",
        ] {
            let config = config(&format!("relay_name = \"{name}\""));
            config.validate().unwrap();
            assert_eq!(config.relay_host(), name);
            assert!(config.control_url().starts_with(&format!("wss://{name}/")));
            assert_eq!(config.origin("home"), "https://home.t3.example.com");
        }
        for wrong in [
            "relay_name = \"syd1.t3.example.com\"",
            "relay_name = \"a--syd1.t3.example.com\"",
            "relay_name = \"relay.syd1.t3.example.com\"\nnested_addresses = true",
            "relay_name = \"Syd1.example.net\"",
            "relay_name = \"syd1\"",
            "relay_name = \"https://syd1.example.net\"",
        ] {
            assert!(config(wrong).validate().is_err(), "{wrong}");
        }
    }

    #[test]
    fn forwarding_has_defaults_and_bounds() {
        let forward = |extra: &str| config(&format!("[http_forward]\n{extra}"));
        let defaults = HttpForward {
            open_timeout_seconds: 7,
            idle_timeout_seconds: 4,
            idle_connections: 8,
            device_return_seconds: 0,
        };
        assert_eq!(config("").http_forward, defaults);
        let one = forward("idle_timeout_seconds = 60");
        one.validate().unwrap();
        assert_eq!(
            one.http_forward,
            HttpForward {
                idle_timeout_seconds: 60,
                ..defaults
            }
        );
        for (setting, good, bad) in [
            ("open_timeout_seconds", [1, 60], &[0, 61][..]),
            ("idle_timeout_seconds", [1, 300], &[0, 301]),
            ("idle_connections", [0, 16], &[17]),
            ("device_return_seconds", [0, 10], &[11]),
        ] {
            for value in good {
                forward(&format!("{setting} = {value}")).validate().unwrap();
            }
            for value in bad {
                let refused = forward(&format!("{setting} = {value}")).validate();
                let said = refused.unwrap_err().to_string();
                let range = format!("{}..={}", good[0], good[1]);
                assert!(said.contains(setting) && said.ends_with(&range), "{said}");
            }
        }
        for wrong in [
            "idle_timeout = 4",
            "idle_connections = -1",
            "idle_timeout_seconds = \"4s\"",
        ] {
            let text = format!("domain = \"a.b\"\nstate_dir = \"/s\"\n[http_forward]\n{wrong}");
            assert!(toml::from_str::<ServiceConfig>(&text).is_err(), "{wrong}");
        }
    }

    #[test]
    fn half_a_setting_is_refused() {
        assert!(config("[connect]").validate().is_ok());
        for extra in [
            "[connect]\nbind = \"0.0.0.0:8445\"",
            "tls_cert_chain = \"/c\"",
            "tls_cert_chain = \"/c\"\ntls_private_key = \"/k\"\nclient_ip_header = \"x-ip\"",
            "client_ip_header = \"X-Ip\"",
            "public_port = 0",
        ] {
            assert!(config(extra).validate().is_err(), "{extra}");
        }
    }

    #[test]
    fn cloudfront_needs_a_key_to_know_it_by() {
        const TLS: &str = "tls_cert_chain = \"/c\"\ntls_private_key = \"/k\"\n";
        let (one, two) = ("a".repeat(64), "0".repeat(64));
        let table = |pins: &[&str]| {
            format!(
                "[cloudfront]\norigin_client_ca = \"/ca\"\norigin_client_spki_sha256 = {pins:?}"
            )
        };
        for pins in [&[one.as_str()][..], &[&one, &two]] {
            let config = config(&format!("{TLS}{}", table(pins)));
            config.validate().unwrap();
            assert_eq!(config.address_header(), Some("x-forwarded-for"));
        }
        let upper = "A".repeat(64);
        for pins in [
            &[][..],
            &["ab"],
            &[&upper],
            &[&one, &one],
            &[&one, &two, &"1".repeat(64)],
        ] {
            assert!(
                config(&format!("{TLS}{}", table(pins))).validate().is_err(),
                "{pins:?}"
            );
        }
        for around in ["", "client_ip_header = \"x-ip\"\n"] {
            assert!(
                config(&format!("{around}{}", table(&[&one])))
                    .validate()
                    .is_err()
            );
        }
        assert!(
            config(&format!(
                "{TLS}client_ip_header = \"x-ip\"\n{}",
                table(&[&one])
            ))
            .validate()
            .is_err()
        );
    }

    #[test]
    fn a_tenant_cannot_take_a_name_that_is_not_a_tenants() {
        assert!(is_tenant_label("home"));
        for label in [
            "relay",
            "t3-origin",
            "laptop--home",
            "Home",
            "a.b",
            "-a",
            "",
        ] {
            assert!(!is_tenant_label(label), "{label}");
        }
        let longest = "a".repeat(MAX_TENANT_LABEL);
        assert!(is_tenant_label(&longest) && !is_tenant_label(&(longest.clone() + "a")));
        let name = "b".repeat(tunnel_catalog::MAX_ADDRESS_NAME);
        assert!(is_label(&config("").address_label(&name, &longest)));
    }
}
