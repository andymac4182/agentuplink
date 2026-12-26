//! What a client of HTTP CONNECT asks a device to open (docs/connect.md).
//!
//! The relay ends the client's HTTP, the device ends the tunnel: it dials the
//! target and says so before the client hears of a success.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
};

/// `POST` opens one stream to the [`Target`] in [`TARGET_HEADER`], among the
/// byte streams of a public address.  Devices and relays from before the
/// connections went through the HTTP proxy know only this way, so each side
/// uses it with such a one.  `200` means that the device opened it, `403` that
/// its owner does not allow it, `502` that nothing answers there and `504` that
/// it took too long.
pub const CONNECT_PATH: &str = "/connect";

/// Names the [`Target`], as `tcp:127.0.0.1:5900`.
pub const TARGET_HEADER: &str = "uplink-target";

/// Where a client asks for a target at a device's address, and where the
/// relay asks the device for it, before the protocol, the host and the port
/// (RFC 9298, section 2).
///
/// A device answers `200` once it has the connection, `403` if its owner does
/// not allow it, `502` if nothing answers there, `503` if it has too many and
/// `504` if it took too long.
pub const TEMPLATE: &str = "/.well-known/masque/";

/// The app that people sign in to for connecting through their devices.
pub const CONNECT_CLIENT_ID: &str = "agentuplink-connect";

/// What a client calls the device it connects through.
pub const THIS_DEVICE: &str = "localhost";

const MAX_NAME: usize = 253;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Protocol {
    /// The two bodies are the two directions of the connection.
    Tcp,
    /// The two bodies are capsules (RFC 9297), as in CONNECT-UDP (RFC 9298).
    Udp,
}

impl Protocol {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// What HTTP calls it when a client asks for it (RFC 9298, section 8.2,
    /// and draft-ietf-httpbis-connect-tcp).
    #[must_use]
    pub const fn upgrade_token(self) -> &'static str {
        match self {
            Self::Tcp => "connect-tcp",
            Self::Udp => "connect-udp",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

/// A host as a device looks at it: an address or a name, and no other
/// spelling of an address.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum TargetHost {
    Address(IpAddr),
    /// In lower case, without a final dot.
    Name(String),
}

impl TargetHost {
    #[must_use]
    pub fn this_device() -> Self {
        Self::Name(THIS_DEVICE.to_owned())
    }

    #[must_use]
    pub fn is_this_device(&self) -> bool {
        matches!(self, Self::Name(name) if name == THIS_DEVICE)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Target {
    pub protocol: Protocol,
    pub host: TargetHost,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetError;

impl fmt::Display for TargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the target is a host and a port, such as 127.0.0.1:5900")
    }
}

impl std::error::Error for TargetError {}

impl FromStr for TargetHost {
    type Err = TargetError;

    /// Take a host with or without the brackets of an IPv6 address.
    fn from_str(text: &str) -> Result<Self, TargetError> {
        let bare = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'));
        if let Ok(address) = bare.unwrap_or(text).parse::<IpAddr>() {
            // `::ffff:127.0.0.1` is that very IPv4 address to a dialer.
            return Ok(Self::Address(address.to_canonical()));
        }
        let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
        let label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        // Resolvers read `127.1`, `0x7f.1` and `2130706433` as addresses.
        let last = name.rsplit('.').next().unwrap_or_default();
        let number = last.bytes().all(|byte| byte.is_ascii_digit()) || last.starts_with("0x");
        if bare.is_some() || name.len() > MAX_NAME || number || !name.split('.').all(label) {
            return Err(TargetError);
        }
        Ok(Self::Name(name))
    }
}

impl fmt::Display for TargetHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(IpAddr::V6(address)) => write!(formatter, "[{address}]"),
            Self::Address(address) => address.fmt(formatter),
            Self::Name(name) => formatter.write_str(name),
        }
    }
}

impl Target {
    /// # Errors
    /// Port zero, or a host that is neither an address nor a name.
    pub fn new(protocol: Protocol, host: &str, port: u16) -> Result<Self, TargetError> {
        if port == 0 {
            return Err(TargetError);
        }
        Ok(Self {
            protocol,
            host: host.parse()?,
            port,
        })
    }

    /// `host:port`, or a port alone for the device itself.
    ///
    /// # Errors
    /// Anything else.
    pub fn parse(protocol: Protocol, text: &str) -> Result<Self, TargetError> {
        let (host, port) = text.rsplit_once(':').unwrap_or((THIS_DEVICE, text));
        // An IPv6 address needs its brackets here.
        if host.contains(':') && !host.starts_with('[') {
            return Err(TargetError);
        }
        Self::new(protocol, host, port.parse().map_err(|_| TargetError)?)
    }
}

impl Target {
    /// Its path at a device's address.
    #[must_use]
    pub fn path(&self) -> String {
        let host = match &self.host {
            TargetHost::Address(address) => address.to_string().replace(':', "%3A"),
            TargetHost::Name(name) => name.clone(),
        };
        format!("{TEMPLATE}{}/{host}/{}/", self.protocol.name(), self.port)
    }

    /// What a path at a device's address asks for: nothing without a
    /// protocol, and no target if the rest cannot be read.
    #[must_use]
    pub fn in_path(path: &str) -> Option<(Protocol, Option<Self>)> {
        let (protocol, rest) = path.strip_prefix(TEMPLATE)?.split_once('/')?;
        let protocol = Protocol::parse(protocol)?;
        let target = || {
            let (host, port) = rest.strip_suffix('/').unwrap_or(rest).split_once('/')?;
            let host = percent_decoded(host)?;
            // A zone is no part of an address that means the same elsewhere.
            Self::new(protocol, &host, port.parse().ok()?).ok()
        };
        Some((protocol, target()))
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(text: &str) -> Result<Self, TargetError> {
        let (protocol, rest) = text.split_once(':').ok_or(TargetError)?;
        Self::parse(Protocol::parse(protocol).ok_or(TargetError)?, rest)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}",
            self.protocol.name(),
            self.host,
            self.port
        )
    }
}

fn percent_decoded(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let digits = [bytes.next()?, bytes.next()?];
            let digits = std::str::from_utf8(&digits).ok()?;
            u8::from_str_radix(digits, 16).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

/// Whether a cloud machine may get its credentials there.
fn has_credentials(address: Ipv4Addr) -> bool {
    address.is_link_local()
        // Alibaba's, Oracle's and Azure's.
        || address == Ipv4Addr::new(100, 100, 100, 200)
        || address == Ipv4Addr::new(192, 0, 0, 192)
        || address == Ipv4Addr::new(168, 63, 129, 16)
}

/// Addresses that no device opens for anyone, whatever its owner allows.
/// Cloud machines get their credentials from some, and the others are no
/// single machine, or are the device under a name its owner did not write.
#[must_use]
pub fn is_never_opened(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            has_credentials(address)
                || address.is_unspecified()
                || address.octets()[0] == 0
                || address.is_broadcast()
                || address.is_multicast()
                || address.octets()[0] >= 240
        }
        IpAddr::V6(address) => {
            let parts = address.segments();
            let embedded = |high: u16, low: u16| {
                let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            };
            // The NAT64 of a network's own (RFC 8215) has the IPv4 address in one
            // of these places (RFC 6052, section 2.2).
            let octets = address.octets();
            let places = [
                [6, 7, 9, 10],
                [7, 9, 10, 11],
                [9, 10, 11, 12],
                [12, 13, 14, 15],
            ];
            let translated = |place: [usize; 4]| has_credentials(place.map(|at| octets[at]).into());
            address.is_unspecified()
                || address.is_multicast()
                || (parts[..3] == [0x64, 0xff9b, 1] && places.into_iter().any(translated))
                || parts[0] & 0xffc0 == 0xfe80
                // AWS's, for every service of theirs, Scaleway's and Google's.
                || parts[..2] == [0xfd00, 0x0ec2]
                || parts == [0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x0042]
                || parts == [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]
                // The old spelling of an IPv4 address, NAT64 and 6to4.
                || (parts[..6] == [0; 6] && !address.is_loopback())
                || (parts[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                    && is_never_opened(embedded(parts[6], parts[7])))
                || (parts[0] == 0x2002 && is_never_opened(embedded(parts[1], parts[2])))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_has_one_spelling() {
        for (text, same) in [
            ("tcp:127.0.0.1:5900", "tcp:127.0.0.1:5900"),
            ("tcp:5900", "tcp:localhost:5900"),
            ("tcp:LOCALHOST.:22", "tcp:localhost:22"),
            ("udp:[::1]:53", "udp:[::1]:53"),
            ("tcp:[::ffff:127.0.0.1]:80", "tcp:127.0.0.1:80"),
            ("tcp:db.internal:5432", "tcp:db.internal:5432"),
        ] {
            assert_eq!(text.parse::<Target>().unwrap().to_string(), same, "{text}");
        }
        assert!("tcp:5900".parse::<Target>().unwrap().host.is_this_device());
        let path = "udp:[::1]:53".parse::<Target>().unwrap().path();
        assert_eq!(path, "/.well-known/masque/udp/%3A%3A1/53/");
        let (_, read) = Target::in_path(&path).unwrap();
        assert_eq!(read.unwrap().to_string(), "udp:[::1]:53");
    }

    #[test]
    fn what_a_resolver_may_read_otherwise_is_refused() {
        for text in [
            "tcp:127.1:80",
            "tcp:2130706433:80",
            "tcp:0x7f000001:80",
            "tcp:10.0.0.0x1:80",
            "tcp:::1:80",
            "tcp:[db]:80",
            "tcp:db:0",
            "tcp:db:65536",
            "tcp:db",
            "tcp:a b:80",
            "tcp:a/b:80",
            "tcp:-a:80",
            "tcp:a..b:80",
            "tcp::80",
            "tcp:user@db:80",
            "tcp:fe80::1%eth0:80",
            "sctp:db:80",
            "",
        ] {
            assert!(text.parse::<Target>().is_err(), "{text}");
        }
    }

    #[test]
    fn metadata_services_are_never_opened() {
        for address in [
            "169.254.169.254",
            "169.254.170.2",
            "::ffff:169.254.169.254",
            "::a9fe:a9fe",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:a9fe:a9:fe00::",
            "64:ff9b:1:fa9:fe:a9fe::",
            "64:ff9b:1:ffff:a9:fea9:fe00:0",
            "fd00:ec2::254",
            "fe80::1",
            "100.100.100.200",
            "168.63.129.16",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert!(is_never_opened(address.parse().unwrap()), "{address}");
        }
        for address in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "192.168.1.9",
            "fd12::5",
            "64:ff9b:1::a00:5",
        ] {
            assert!(!is_never_opened(address.parse().unwrap()), "{address}");
        }
    }
}
