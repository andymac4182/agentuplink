//! When the certificates this relay serves stop being valid.
//!
//! A relay keeps serving a certificate after it expires; it is every new
//! client that then refuses the handshake, so from the relay's side an
//! expired certificate looks like quiet (the Fly demo relay's certificate
//! expired unnoticed on 2026-12-24).  The relay therefore says when each
//! certificate it loaded ends:
//!
//! - `tunnel_relay_certificate_not_after_seconds{certificate=...}` on the
//!   metrics listener, which `deploy/monitoring/alerts.yml` compares with the
//!   clock;
//! - one line per certificate when `serve` starts, loud when the end is near
//!   or past.
//!
//! The relay reads its certificates once, at start, so one observation per
//! certificate per process is the whole truth.  The values are independent
//! atomics: written at start, read by scrapes, no lock.

use std::sync::atomic::{AtomicI64, Ordering};

use x509_parser::pem::Pem;

/// A certificate the relay presents to someone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServingCertificate {
    /// The device listener's server certificate.
    DeviceServer,
    /// The consumer (public HTTPS) listener's server certificate.
    ConsumerServer,
    /// The cluster peer identity, client and server on the private HTTP/3
    /// listener.
    Peer,
}

impl ServingCertificate {
    /// Every certificate, in the order they are reported.
    pub const ALL: [Self; 3] = [Self::DeviceServer, Self::ConsumerServer, Self::Peer];

    /// The fixed `certificate` label and log name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeviceServer => "device_server",
            Self::ConsumerServer => "consumer_server",
            Self::Peer => "peer",
        }
    }

    fn cell(self) -> &'static AtomicI64 {
        static DEVICE_SERVER: AtomicI64 = AtomicI64::new(UNOBSERVED);
        static CONSUMER_SERVER: AtomicI64 = AtomicI64::new(UNOBSERVED);
        static PEER: AtomicI64 = AtomicI64::new(UNOBSERVED);
        match self {
            Self::DeviceServer => &DEVICE_SERVER,
            Self::ConsumerServer => &CONSUMER_SERVER,
            Self::Peer => &PEER,
        }
    }

    /// The observed end of validity, in seconds since the Unix epoch, or
    /// `None` when this process loaded no such certificate.
    #[must_use]
    pub fn not_after(self) -> Option<i64> {
        match self.cell().load(Ordering::Relaxed) {
            UNOBSERVED => None,
            seconds => Some(seconds),
        }
    }
}

const UNOBSERVED: i64 = i64::MIN;

/// Below this much remaining validity the start-up line is a warning.  The
/// alert rules use the same fourteen days for their first warning.
pub const WARNING_SECONDS: i64 = 14 * 24 * 60 * 60;

/// Why a certificate's end could not be read.
#[derive(Debug, Eq, PartialEq)]
pub struct UnreadableCertificate(&'static str);

impl std::fmt::Display for UnreadableCertificate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for UnreadableCertificate {}

/// The end of validity of the first certificate in a PEM chain: the leaf the
/// relay presents.
///
/// # Errors
///
/// The bytes hold no PEM certificate, or its structure does not parse.
pub fn leaf_not_after(chain_pem: &[u8]) -> Result<i64, UnreadableCertificate> {
    let pem = Pem::iter_from_buffer(chain_pem)
        .find_map(|block| block.ok().filter(|pem| pem.label == "CERTIFICATE"))
        .ok_or(UnreadableCertificate("no PEM certificate found"))?;
    let certificate = pem
        .parse_x509()
        .map_err(|_| UnreadableCertificate("the first certificate does not parse"))?;
    Ok(certificate.validity().not_after.timestamp())
}

/// Record the end of validity of a certificate this process serves.  A chain
/// that cannot be read leaves the certificate unobserved: loading it for TLS
/// is what refuses it, with that loader's own error.
pub fn observe(certificate: ServingCertificate, chain_pem: &[u8]) {
    if let Ok(not_after) = leaf_not_after(chain_pem) {
        certificate.cell().store(not_after, Ordering::Relaxed);
    }
}

/// How a certificate stands against a clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Standing {
    /// More than [`WARNING_SECONDS`] left.
    Valid,
    /// Still valid, with this many whole days left (0 to 13).
    ExpiresSoon { days: i64 },
    /// Already expired, this many whole days ago.
    Expired { days: i64 },
}

/// Judge an end of validity against `now`, both in Unix seconds.
#[must_use]
pub const fn standing(not_after: i64, now: i64) -> Standing {
    let remaining = not_after.saturating_sub(now);
    if remaining <= 0 {
        Standing::Expired {
            days: remaining.saturating_neg() / 86_400,
        }
    } else if remaining <= WARNING_SECONDS {
        Standing::ExpiresSoon {
            days: remaining / 86_400,
        }
    } else {
        Standing::Valid
    }
}

/// The start-up line for one certificate: its name, its end, and for a
/// certificate near or past its end, what happens and what to do.
#[must_use]
pub fn startup_line(certificate: ServingCertificate, not_after: i64, now: i64) -> String {
    let name = certificate.name();
    let until = chrono::DateTime::from_timestamp(not_after, 0).map_or_else(
        || format!("{not_after}s"),
        |time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    );
    match standing(not_after, now) {
        Standing::Valid => {
            format!("tunnel-relay certificate: certificate={name} not_after={until} state=valid")
        }
        Standing::ExpiresSoon { days } => format!(
            "tunnel-relay certificate WARNING: certificate={name} not_after={until} state=expires_soon days_left={days}. \
             When it expires every new TLS handshake is refused by the client while this relay keeps running. \
             Renew it and restart this relay before then (docs/deployment.md, \"Certificates\")."
        ),
        Standing::Expired { days } => format!(
            "tunnel-relay certificate ERROR: certificate={name} not_after={until} state=expired days_ago={days}. \
             Clients refuse every new TLS handshake with this relay; it will look idle, not broken. \
             Issue a new certificate and restart this relay (docs/deployment.md, \"Certificates\")."
        ),
    }
}

/// The key and signature algorithms of the first certificate in `pem`, in
/// words an operator can compare with what a listener requires, for example
/// `key RSA, signed with sha256WithRSAEncryption`. Unknown algorithms are
/// given as their object identifiers.
pub fn describe_algorithms(pem: &[u8]) -> Result<String, &'static str> {
    let block = x509_parser::pem::Pem::iter_from_buffer(pem)
        .filter_map(Result::ok)
        .find(|block| block.label == "CERTIFICATE")
        .ok_or("no PEM certificate found")?;
    let certificate = block
        .parse_x509()
        .map_err(|_| "the first certificate does not parse")?;
    let name = |oid: String| match oid.as_str() {
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65".to_owned(),
        "1.2.840.113549.1.1.1" => "RSA".to_owned(),
        "1.2.840.10045.2.1" => "ECDSA".to_owned(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_owned(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_owned(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_owned(),
        "1.3.101.112" => "Ed25519".to_owned(),
        _ => oid,
    };
    Ok(format!(
        "key {}, signed with {}",
        name(certificate.public_key().algorithm.algorithm.to_id_string()),
        name(certificate.signature_algorithm.algorithm.to_id_string())
    ))
}

/// The start-up lines for every certificate this process observed.
#[must_use]
pub fn startup_lines(now: i64) -> Vec<String> {
    ServingCertificate::ALL
        .into_iter()
        .filter_map(|certificate| {
            certificate
                .not_after()
                .map(|not_after| startup_line(certificate, not_after, now))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn chain(not_after: time::OffsetDateTime) -> String {
        let mut parameters =
            rcgen::CertificateParams::new(vec!["relay.example.test".to_owned()]).expect("names");
        parameters.not_before = not_after - time::Duration::days(90);
        parameters.not_after = not_after;
        let key = rcgen::KeyPair::generate().expect("key");
        let leaf = parameters.self_signed(&key).expect("leaf").pem();
        // A second certificate with a different end stands in for the issuer:
        // only the leaf, first in the chain, is the one clients check first.
        let mut issuer =
            rcgen::CertificateParams::new(vec!["ca.example.test".to_owned()]).expect("names");
        issuer.not_after = not_after + time::Duration::days(3650);
        let issuer_key = rcgen::KeyPair::generate().expect("key");
        format!(
            "{leaf}{}",
            issuer.self_signed(&issuer_key).expect("issuer").pem()
        )
    }

    #[test]
    fn the_end_read_is_the_leafs() {
        let end = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        assert_eq!(leaf_not_after(chain(end).as_bytes()), Ok(1_800_000_000));
    }

    #[test]
    fn algorithms_are_named_for_an_operator() {
        let end = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        let described = describe_algorithms(chain(end).as_bytes()).expect("a certificate");
        assert!(
            described.starts_with("key ECDSA, signed with ecdsa-with-SHA"),
            "{described}"
        );
        assert_eq!(
            describe_algorithms(b"not pem"),
            Err("no PEM certificate found")
        );
    }

    #[test]
    fn bytes_that_are_not_a_certificate_are_refused_by_name() {
        for (bytes, reason) in [
            (&b""[..], "no PEM certificate found"),
            (&b"not pem"[..], "no PEM certificate found"),
            (
                &b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"[..],
                "no PEM certificate found",
            ),
            (
                &b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"[..],
                "the first certificate does not parse",
            ),
        ] {
            assert_eq!(
                leaf_not_after(bytes).expect_err("refused").to_string(),
                reason
            );
        }
    }

    #[test]
    fn standing_changes_at_the_end_and_fourteen_days_before_it() {
        let end = 1_800_000_000;
        for (now, expected) in [
            (end - WARNING_SECONDS - 1, Standing::Valid),
            (end - WARNING_SECONDS, Standing::ExpiresSoon { days: 14 }),
            (
                end - WARNING_SECONDS + 1,
                Standing::ExpiresSoon { days: 13 },
            ),
            (end - DAY, Standing::ExpiresSoon { days: 1 }),
            (end - 1, Standing::ExpiresSoon { days: 0 }),
            (end, Standing::Expired { days: 0 }),
            (end + DAY - 1, Standing::Expired { days: 0 }),
            (end + DAY, Standing::Expired { days: 1 }),
            (
                i64::MAX,
                Standing::Expired {
                    days: (i64::MAX - end) / DAY,
                },
            ),
            (i64::MIN, Standing::Valid),
        ] {
            assert_eq!(standing(end, now), expected, "now={now}");
        }
    }

    #[test]
    fn each_line_names_the_certificate_its_end_and_what_to_do() {
        let end = 1_800_000_000;
        let valid = startup_line(ServingCertificate::Peer, end, end - 60 * DAY);
        assert_eq!(
            valid,
            "tunnel-relay certificate: certificate=peer not_after=2027-01-15T08:00:00Z state=valid"
        );
        let soon = startup_line(ServingCertificate::DeviceServer, end, end - 3 * DAY);
        assert!(
            soon.contains("WARNING: certificate=device_server "),
            "{soon}"
        );
        assert!(soon.contains("state=expires_soon days_left=3."), "{soon}");
        assert!(soon.contains("Renew it and restart this relay"), "{soon}");
        let expired = startup_line(ServingCertificate::ConsumerServer, end, end + DAY);
        assert!(
            expired.contains("ERROR: certificate=consumer_server "),
            "{expired}"
        );
        assert!(expired.contains("state=expired days_ago=1."), "{expired}");
        assert!(
            expired.contains("Issue a new certificate and restart this relay"),
            "{expired}"
        );
    }

    #[test]
    fn an_observed_certificate_is_reported_and_an_unreadable_one_is_not() {
        let before = ServingCertificate::Peer.not_after();
        observe(ServingCertificate::Peer, b"not a certificate");
        assert_eq!(ServingCertificate::Peer.not_after(), before);
        let end = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        observe(ServingCertificate::Peer, chain(end).as_bytes());
        assert_eq!(ServingCertificate::Peer.not_after(), Some(1_800_000_000));
        let lines = startup_lines(1_800_000_000 - 60 * DAY);
        assert!(
            lines
                .iter()
                .any(|line| line.contains("certificate=peer not_after=2027-01-15T08:00:00Z")),
            "{lines:?}"
        );
    }
}
