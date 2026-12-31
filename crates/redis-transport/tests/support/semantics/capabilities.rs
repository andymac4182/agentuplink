//! Select optional semantic tests from a fixed, versioned list. Server
//! metadata never supplies a command or argument for a subsequent request.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::{Client, array, bulk};
use redis_transport::Value;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Version(pub(super) u16, pub(super) u16, pub(super) u16);

impl std::fmt::Display for Version {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "{}.{}.{}", self.0, self.1, self.2)
    }
}

// A vertical bar denotes a subcommand advertised in COMMAND INFO.
// ZRANGE's BYSCORE and BYLEX are options added in 6.2, not subcommands.
const FEATURES: &[(&str, Version)] = &[
    ("DELEX", Version(8, 4, 0)),
    ("DELIFEQ", Version(9, 0, 0)),
    ("DIGEST", Version(8, 4, 0)),
    ("INCREX", Version(8, 8, 0)),
    ("MSETEX", Version(8, 4, 0)),
    ("BLMOVEM", Version(8, 10, 0)),
    ("LMOVEM", Version(8, 10, 0)),
    ("HEXPIRE", Version(7, 4, 0)),
    ("HEXPIREAT", Version(7, 4, 0)),
    ("HEXPIRETIME", Version(7, 4, 0)),
    ("HPERSIST", Version(7, 4, 0)),
    ("HPEXPIRE", Version(7, 4, 0)),
    ("HPEXPIREAT", Version(7, 4, 0)),
    ("HPEXPIRETIME", Version(7, 4, 0)),
    ("HPTTL", Version(7, 4, 0)),
    ("HTTL", Version(7, 4, 0)),
    ("HGETDEL", Version(8, 0, 0)),
    ("HGETEX", Version(8, 0, 0)),
    ("HSETEX", Version(8, 0, 0)),
    ("XCFGSET", Version(8, 6, 0)),
    ("XIDMPRECORD", Version(8, 6, 2)),
    ("XNACK", Version(8, 8, 0)),
    ("XINFO|STREAM", Version(5, 0, 0)),
    ("XINFO|GROUPS", Version(5, 0, 0)),
    ("XINFO|CONSUMERS", Version(5, 0, 0)),
    ("XGROUP|CREATECONSUMER", Version(6, 2, 0)),
    ("XAUTOCLAIM", Version(6, 2, 0)),
    ("XACKDEL", Version(8, 2, 0)),
    ("XDELEX", Version(8, 2, 0)),
    ("SDIFFCARD", Version(8, 10, 0)),
    ("SUNIONCARD", Version(8, 10, 0)),
    ("ZRANDMEMBER", Version(6, 2, 0)),
    ("ZMSCORE", Version(6, 2, 0)),
    ("ZRANGE", Version(6, 2, 0)),
    ("ZRANGESTORE", Version(6, 2, 0)),
    ("ZUNION", Version(6, 2, 0)),
    ("ZINTER", Version(6, 2, 0)),
    ("ZDIFF", Version(6, 2, 0)),
    ("ZDIFFSTORE", Version(6, 2, 0)),
    ("ZINTERCARD", Version(7, 0, 0)),
    ("ZMPOP", Version(7, 0, 0)),
    ("GEOSEARCH", Version(6, 2, 0)),
    ("GEOSEARCHSTORE", Version(6, 2, 0)),
];

pub(super) const ARRAYS: &[&str] = &[
    "ARCOUNT",
    "ARDEL",
    "ARDELRANGE",
    "ARGET",
    "ARGETRANGE",
    "ARGREP",
    "ARINFO",
    "ARINSERT",
    "ARLASTITEMS",
    "ARLEN",
    "ARMGET",
    "ARMSET",
    "ARNEXT",
    "AROP",
    "ARRING",
    "ARSCAN",
    "ARSEEK",
    "ARSET",
];
pub(super) const PATH_HASHES: &[&str] = &[
    "PHDEL",
    "PHGET",
    "PHGETALL",
    "PHMGET",
    "PHMSET",
    "PHPATHCOUNT",
    "PHPATHDEL",
    "PHPATHEXISTS",
    "PHPATHSCAN",
    "PHPREFIXES",
    "PHSCAN",
    "PHSET",
];
pub(super) const VECTOR_SETS: &[&str] = &[
    "VADD",
    "VCARD",
    "VDIM",
    "VEMB",
    "VGETATTR",
    "VINFO",
    "VISMEMBER",
    "VLINKS",
    "VRANDMEMBER",
    "VRANGE",
    "VREM",
    "VSETATTR",
    "VSIM",
];

// Each multi-command probe requires its complete vocabulary. In particular,
// VRANGE was added in 8.4, after the initial vector set commands in 8.0.
fn features() -> impl Iterator<Item = (&'static str, Version)> {
    let groups = [
        (ARRAYS, Version(8, 8, 0)),
        (PATH_HASHES, Version(9, 2, 0)),
        (VECTOR_SETS, Version(8, 4, 0)),
    ];
    FEATURES.iter().copied().chain(
        groups
            .into_iter()
            .flat_map(|(names, version)| names.iter().map(move |&name| (name, version))),
    )
}

pub(super) struct Capabilities {
    pub(super) flavor: &'static str,
    pub(super) version: Version,
    supported: HashSet<&'static str>,
}

fn base(name: &str) -> &str {
    name.split_once('|').map_or(name, |(command, _)| command)
}

impl Capabilities {
    pub(super) async fn discover(client: &mut Client<'_>) -> Self {
        let info = client.run(&["INFO", "server"]).await;
        let (flavor, version) = server_version(bulk(info.value(), "INFO server"));
        assert!(
            version >= Version(5, 0, 0),
            "stream probe requires Redis 5.0 or later; server reports {flavor} {version}"
        );

        let commands: BTreeSet<_> = features().map(|(name, _)| base(name)).collect();
        let mut request = vec!["COMMAND", "INFO"];
        request.extend(commands.iter().copied());
        let reply = client.run(&request).await;
        let rows = array(reply.value(), "COMMAND INFO");
        assert_eq!(rows.len(), commands.len(), "COMMAND INFO result count");

        let mut advertised = HashMap::new();
        for (expected, row) in commands.into_iter().zip(rows) {
            if matches!(row, Value::Null | Value::NullArray) {
                continue;
            }
            let fields = array(row, "COMMAND INFO entry");
            assert!(bulk(fields[0], "COMMAND INFO name").eq_ignore_ascii_case(expected.as_bytes()));
            let contexts = fields.get(9).map(|value| {
                array(*value, "COMMAND INFO subcommands")
                    .into_iter()
                    .map(|entry| {
                        let fields = array(entry, "COMMAND INFO subcommand");
                        bulk(fields[0], "COMMAND INFO subcommand name")
                    })
                    .collect::<Vec<_>>()
            });
            advertised.insert(expected, contexts);
        }

        let mut supported = HashSet::new();
        for (name, minimum) in features() {
            let Some(contexts) = advertised.get(base(name)) else {
                continue;
            };
            if version < minimum {
                continue;
            }
            if name.contains('|') {
                // Redis 5 and 6 may expose only the top-level command.
                let available = contexts
                    .as_ref()
                    .map_or(version < Version(7, 0, 0), |names| {
                        names
                            .iter()
                            .any(|actual| actual.eq_ignore_ascii_case(name.as_bytes()))
                    });
                if !available {
                    continue;
                }
            }
            supported.insert(name);
        }
        Self {
            flavor,
            version,
            supported,
        }
    }

    pub(super) fn supports_extended_bitop(&self) -> bool {
        // These are Redis 8.2 options for an existing command, so COMMAND
        // INFO cannot distinguish their support from the older BITOP forms.
        self.flavor == "Redis-compatible" && self.version >= Version(8, 2, 0)
    }

    pub(super) fn supports_all(&self, commands: &[&str]) -> bool {
        commands.iter().all(|command| self.supports(command))
    }

    pub(super) fn supports(&self, name: &str) -> bool {
        assert!(
            features().any(|(feature, _)| feature == name),
            "unlisted semantic capability {name}"
        );
        self.supported.contains(name)
    }
}

fn server_version(info: &[u8]) -> (&'static str, Version) {
    let info = std::str::from_utf8(info).expect("INFO server should be UTF-8");
    let field = |name: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix(name))
            .filter(|value| !value.is_empty())
    };
    let (flavor, raw) = match field("valkey_version:") {
        Some(version) => ("Valkey", version),
        None => (
            "Redis-compatible",
            field("redis_version:").expect("INFO server should name the server version"),
        ),
    };
    (flavor, parse_version(raw))
}

fn parse_version(raw: &str) -> Version {
    fn component(raw: &str) -> u16 {
        let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
        assert!(digits > 0, "invalid server version component");
        raw[..digits]
            .parse()
            .expect("server version component exceeds u16")
    }

    let mut parts = raw.split('.');
    let major = component(parts.next().expect("server version has a major number"));
    let minor = component(parts.next().expect("server version has a minor number"));
    let patch = parts.next().map_or(0, component);
    Version(major, minor, patch)
}
