//! What this device opens for whoever connects through it.
//!
//! Nothing, until its owner writes a rule.  The rules are in a file on the
//! device and the relay never sends one, so nobody who has the relay can
//! open more.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    path::Path,
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tunnel_connector::{Protocol, Target, TargetHost, is_never_opened};

/// How soon a change of the file counts, for open connections too.
const LOOK: Duration = Duration::from_secs(2);
const MAX_FILE: u64 = 64 * 1024;
/// A name with more addresses is no single service.
const MAX_ADDRESSES: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Hosts {
    /// This device, by its loopback addresses.
    Here,
    /// Addresses that begin with these bits.
    Network(IpAddr, u8),
    Name(String),
}

/// One line of what is allowed: `tcp:5900`, `tcp:192.168.1.0/24:22`,
/// `udp:db.internal:5000-5010`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    protocol: Protocol,
    hosts: Hosts,
    ports: RangeInclusive<u16>,
}

fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(address) => (u128::from(u32::from(address)) << 96, 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    }
}

fn is_in(address: IpAddr, network: IpAddr, length: u8) -> bool {
    let ((address, width), (network, other)) = (bits(address), bits(network));
    width == other
        && u32::from(length)
            .checked_sub(1)
            .is_none_or(|last| (address ^ network) >> (127 - last) == 0)
}

impl FromStr for Rule {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = |why: &str| format!("{text}: {why}");
        let shape =
            "a rule is tcp:PORT, tcp:HOST:PORT or udp:HOST:PORT, with one port or FIRST-LAST";
        let (protocol, rest) = text.split_once(':').ok_or_else(|| wrong(shape))?;
        let protocol = Protocol::parse(protocol).ok_or_else(|| wrong(shape))?;
        let (host, ports) = rest
            .rsplit_once(':')
            .map_or((None, rest), |(host, ports)| (Some(host), ports));
        let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
        let port = |port: &str| port.parse::<u16>().ok().filter(|port| *port > 0);
        let ports = match (port(first), port(last)) {
            (Some(first), Some(last)) if first <= last => first..=last,
            _ => return Err(wrong(shape)),
        };
        let hosts = match host {
            None => Hosts::Here,
            Some(host) => {
                let (host, length) = match host.split_once('/') {
                    Some((host, length)) => (host, Some(length)),
                    None => (host, None),
                };
                if host.contains(':') && !host.starts_with('[') {
                    return Err(wrong("an IPv6 address needs brackets, as in tcp:[::1]:22"));
                }
                match (host.parse().map_err(|_| wrong(shape))?, length) {
                    (host @ TargetHost::Name(_), None) if host.is_this_device() => Hosts::Here,
                    (TargetHost::Name(name), None) => Hosts::Name(name),
                    (TargetHost::Name(_), Some(_)) => {
                        return Err(wrong("only an address has a length"));
                    }
                    (TargetHost::Address(address), length) => {
                        let widest = bits(address).1;
                        let length = length
                            .map_or(Some(widest), |length| length.parse().ok())
                            .filter(|length| (1..=widest).contains(length))
                            .ok_or_else(|| wrong("the length of a network is wrong"))?;
                        let whole = length == widest;
                        if whole && is_never_opened(address) {
                            return Err(wrong(
                                "this address is never opened, because cloud machines keep their credentials at such ones",
                            ));
                        }
                        let rest = bits(address).0 << (length - 1) << 1;
                        if rest != 0 {
                            return Err(wrong("the network has bits after its length"));
                        }
                        Hosts::Network(address, length)
                    }
                }
            }
        };
        Ok(Self {
            protocol,
            hosts,
            ports,
        })
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:", self.protocol.name())?;
        match &self.hosts {
            Hosts::Here => {}
            Hosts::Name(name) => write!(formatter, "{name}:")?,
            Hosts::Network(address, length) => {
                match address {
                    IpAddr::V4(address) => write!(formatter, "{address}")?,
                    IpAddr::V6(address) => write!(formatter, "[{address}]")?,
                }
                if *length < bits(*address).1 {
                    write!(formatter, "/{length}")?;
                }
                formatter.write_str(":")?;
            }
        }
        if self.ports.start() == self.ports.end() {
            write!(formatter, "{}", self.ports.start())
        } else {
            write!(formatter, "{}-{}", self.ports.start(), self.ports.end())
        }
    }
}

impl Rule {
    fn covers(&self, target: &Target) -> bool {
        self.protocol == target.protocol
            && self.ports.contains(&target.port)
            && match (&self.hosts, &target.host) {
                (Hosts::Here, host) => match host {
                    TargetHost::Address(address) => address.is_loopback(),
                    host @ TargetHost::Name(_) => host.is_this_device(),
                },
                (Hosts::Network(network, length), TargetHost::Address(address)) => {
                    is_in(*address, *network, *length)
                }
                // Its two loopback addresses are both this device.
                (Hosts::Network(network, length), host) => {
                    host.is_this_device()
                        && LOOPBACK
                            .into_iter()
                            .any(|address| is_in(address, *network, *length))
                }
                (Hosts::Name(allowed), TargetHost::Name(name)) => allowed == name,
                (Hosts::Name(_), TargetHost::Address(_)) => false,
            }
    }
}

const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// Why a target has no address to dial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    NotAllowed,
    /// The name leads nowhere, or not now.
    NotFound,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Rules(Vec<Rule>);

impl FromIterator<Rule> for Rules {
    fn from_iter<I: IntoIterator<Item = Rule>>(rules: I) -> Self {
        Self(rules.into_iter().collect())
    }
}

/// The file.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Written {
    #[serde(default)]
    allow: Vec<String>,
}

const HEAD: &str = "\
# What people who sign in as the owner may open through this machine, with
# `tunnel-exit-node forward` or HTTP CONNECT.  Nothing else is ever opened.
#   tcp:5900                this machine
#   tcp:192.168.1.10:22     another one that this machine reaches
#   udp:10.0.0.0/24:5000-5010
";

impl Rules {
    /// # Errors
    /// The first rule that is none.
    pub fn parse(text: &str) -> Result<Self, String> {
        let written: Written = toml::from_str(text).map_err(|error| error.message().to_owned())?;
        written.allow.iter().map(|rule| rule.parse()).collect()
    }

    /// The rules in a file; none if there is no file.
    ///
    /// # Errors
    /// A file that cannot be used, or that someone else could have written.
    pub fn read(path: &Path) -> Result<Self, String> {
        let failed = |error: std::io::Error| format!("{}: {error}", path.display());
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(failed(error)),
        };
        let about = file.metadata().map_err(failed)?;
        if !about.is_file() || about.len() > MAX_FILE {
            return Err(format!("{} is no file of rules", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let me = rustix::process::geteuid().as_raw();
            if about.mode() & 0o022 != 0 || ![0, me].contains(&about.uid()) {
                return Err(format!(
                    "{} is ignored, because others can write it; run: chmod go-w {0}",
                    path.display()
                ));
            }
        }
        let text = std::io::read_to_string(file).map_err(failed)?;
        Self::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Replace the file in one step.
    ///
    /// # Errors
    /// A directory that cannot be written.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        let failed = |error: std::io::Error| format!("{}: {error}", path.display());
        let written = Written {
            allow: self.0.iter().map(ToString::to_string).collect(),
        };
        let text = toml::to_string(&written).map_err(|error| error.to_string())?;
        let directory = path.parent().unwrap_or(Path::new("."));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(directory).map_err(failed)?;
        let staged = directory.join(format!(".connect-{}.toml", uuid::Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let kept = options.open(&staged).and_then(|mut file| {
            std::io::Write::write_all(&mut file, format!("{HEAD}{text}").as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&staged, path)
        });
        kept.map_err(|error| {
            let _ = std::fs::remove_file(&staged);
            failed(error)
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = &Rule> {
        self.0.iter()
    }

    /// `false` when it was there before.
    pub fn add(&mut self, rule: Rule) -> bool {
        let new = !self.0.contains(&rule);
        if new {
            self.0.push(rule);
        }
        new
    }

    /// `false` when it was not there.
    pub fn remove(&mut self, rule: &Rule) -> bool {
        let before = self.0.len();
        self.0.retain(|kept| kept != rule);
        self.0.len() < before
    }

    #[must_use]
    pub fn allows(&self, target: &Target) -> bool {
        self.0.iter().any(|rule| rule.covers(target))
    }

    /// Whether a rule for a name may have led to an address.  A name must not
    /// become a way to what only an address in a rule opens.
    fn may_lead_to(address: IpAddr) -> bool {
        !address.is_loopback() && !is_never_opened(address)
    }

    /// The addresses to dial for a target.  They are looked at here and
    /// dialed as they are, so that a name cannot change in between.
    pub async fn addresses(&self, target: &Target) -> Result<Vec<SocketAddr>, Refused> {
        if !self.allows(target) {
            return Err(Refused::NotAllowed);
        }
        let port = target.port;
        let found: Vec<IpAddr> = match &target.host {
            TargetHost::Address(address) if is_never_opened(*address) => {
                return Err(Refused::NotAllowed);
            }
            TargetHost::Address(address) => vec![*address],
            // A rule may be for one of the two.
            host if host.is_this_device() => LOOPBACK
                .into_iter()
                .filter(|address| {
                    self.allows(&Target {
                        host: TargetHost::Address(*address),
                        ..target.clone()
                    })
                })
                .collect(),
            TargetHost::Name(name) => {
                let found: Vec<IpAddr> = tokio::net::lookup_host((name.as_str(), port))
                    .await
                    .map_err(|_| Refused::NotFound)?
                    .take(MAX_ADDRESSES)
                    .map(|address| address.ip().to_canonical())
                    .collect();
                if !found.iter().all(|address| Self::may_lead_to(*address)) {
                    return Err(Refused::NotAllowed);
                }
                found
            }
        };
        if found.is_empty() {
            return Err(Refused::NotFound);
        }
        Ok(found
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect())
    }
}

/// Keep `rules` as the file has them.  A file that cannot be used allows
/// nothing.
pub(crate) async fn follow(path: &Path, rules: &watch::Sender<Rules>, mut note: impl FnMut(&str)) {
    let mut said = None;
    loop {
        let from = path.to_owned();
        let read = tokio::task::spawn_blocking(move || Rules::read(&from)).await;
        let (now, problem) = match read {
            Ok(Ok(now)) => (now, None),
            Ok(Err(problem)) => (Rules::default(), Some(problem)),
            Err(_) => return,
        };
        rules.send_if_modified(|rules| {
            let changed = *rules != now;
            *rules = now;
            changed
        });
        if problem != said {
            if let Some(problem) = &problem {
                note(problem);
            }
            said = problem;
        }
        tokio::time::sleep(LOOK).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(rules: &[&str]) -> Rules {
        Rules(rules.iter().map(|rule| rule.parse().unwrap()).collect())
    }

    #[test]
    fn nothing_is_open_until_a_rule_says_so() {
        let target = |text: &str| text.parse::<Target>().unwrap();
        for text in ["tcp:22", "tcp:127.0.0.1:5900", "udp:53", "tcp:10.0.0.1:80"] {
            assert!(!Rules::default().allows(&target(text)), "{text}");
        }
        let some = rules(&[
            "tcp:5900",
            "tcp:192.168.1.0/24:22",
            "udp:[fd12::]/16:5000-5010",
            "tcp:db.internal:5432",
            "tcp:127.0.0.1:8080",
        ]);
        for (text, allowed) in [
            ("tcp:5900", true),
            ("tcp:127.0.0.1:5900", true),
            ("tcp:[::1]:5900", true),
            ("udp:5900", false),
            ("tcp:5901", false),
            ("tcp:192.168.1.77:22", true),
            ("tcp:192.168.2.1:22", false),
            ("tcp:192.168.1.77:23", false),
            ("tcp:192.168.1.77:5900", false),
            ("udp:[fd12:1::1]:5010", true),
            ("udp:[fd13::1]:5010", false),
            ("tcp:db.internal:5432", true),
            ("tcp:other.internal:5432", false),
            ("tcp:localhost:8080", true),
            ("tcp:[::1]:8080", false),
        ] {
            assert_eq!(some.allows(&target(text)), allowed, "{text}");
        }
    }

    #[test]
    fn a_rule_is_written_as_it_is_read() {
        for (text, same) in [
            ("tcp:5900", "tcp:5900"),
            ("tcp:localhost:5900", "tcp:5900"),
            ("tcp:10.0.0.0/8:1-65535", "tcp:10.0.0.0/8:1-65535"),
            ("tcp:10.0.0.1/32:22", "tcp:10.0.0.1:22"),
            ("udp:[::1]:53", "udp:[::1]:53"),
            ("udp:[fd00::]/8:53", "udp:[fd00::]/8:53"),
            ("tcp:DB.internal.:5432", "tcp:db.internal:5432"),
        ] {
            assert_eq!(text.parse::<Rule>().unwrap().to_string(), same, "{text}");
        }
        for text in [
            "5900",
            "tcp",
            "tcp:",
            "tcp:0",
            "tcp:10-5",
            "tcp:*:22",
            "tcp:10.0.0.1/8:22",
            "tcp:10.0.0.0/0:22",
            "tcp:10.0.0.0/33:22",
            "tcp:db/8:22",
            "tcp:::1:22",
            "tcp:169.254.169.254:80",
            "icmp:10.0.0.1:1",
        ] {
            assert!(text.parse::<Rule>().is_err(), "{text}");
        }
    }

    #[tokio::test]
    async fn no_rule_leads_to_credentials_of_the_cloud() {
        let wide = rules(&["tcp:168.0.0.0/7:1-65535", "tcp:[fd00::]/8:80", "tcp:5900"]);
        for text in [
            "tcp:169.254.169.254:80",
            "tcp:[::ffff:169.254.169.254]:80",
            "tcp:[fd00:ec2::254]:80",
        ] {
            let target: Target = text.parse().unwrap();
            assert!(wide.allows(&target), "{text} is in the network");
            let found = wide.addresses(&target).await;
            assert_eq!(found, Err(Refused::NotAllowed), "{text}");
        }
        let here = wide.addresses(&"tcp:5900".parse().unwrap()).await.unwrap();
        assert_eq!(
            here,
            [
                "127.0.0.1:5900".parse().unwrap(),
                "[::1]:5900".parse().unwrap()
            ]
        );
        assert!(!Rules::may_lead_to("127.0.0.1".parse().unwrap()));
        assert!(!Rules::may_lead_to("169.254.169.254".parse().unwrap()));
        assert!(Rules::may_lead_to("10.0.0.1".parse().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_others_can_write_allows_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("home/connect.toml");
        assert_eq!(Rules::read(&path), Ok(Rules::default()));
        let some = rules(&["tcp:5900", "udp:10.0.0.0/24:53"]);
        some.write(&path).unwrap();
        assert_eq!(Rules::read(&path), Ok(some));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Rules::read(&path).unwrap_err().contains("chmod"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, "allow = [\"tcp:any\"]").unwrap();
        assert!(Rules::read(&path).is_err());
        std::fs::write(&path, "alow = [\"tcp:5900\"]").unwrap();
        assert!(Rules::read(&path).is_err());
    }
}
