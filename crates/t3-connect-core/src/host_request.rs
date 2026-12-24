//! The arithmetic of host requests: a machine without an account token asks
//! to join one, and a signed-in device approves its exact key.

use crate::{
    digest::{base64url, sha256},
    jwt::spki_der,
    wire::ReportedHost,
};

/// Pending requests and unclaimed approvals live this long.
pub const LIFETIME_DAYS: i64 = 7;
/// A decided or expired request is kept this much longer, so its host can
/// read the outcome.
pub const RETENTION_DAYS: i64 = 7;
pub const MAX_PENDING_PER_ADDRESS: usize = 10;
pub const MAX_PER_NETWORK_DAY: usize = 5;

/// base64url SHA-256 of a key's SPKI DER.  Both screens derive the code the
/// user compares from it.
pub fn key_thumbprint(public_key_pem: &str) -> Option<String> {
    spki_der(public_key_pem).map(|der| base64url(&sha256(&der)))
}

/// The recipient as stored: a digest, never the address.
pub fn address_digest(address: &str) -> String {
    let normalized = address.trim().to_ascii_lowercase();
    base64url(&sha256(
        format!("t3-host-request-address-v1:{normalized}").as_bytes(),
    ))
}

/// `^[^\s@]+@[^\s@]+\.[^\s@]+$`
pub fn is_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    !address.chars().any(char::is_whitespace)
        && !local.is_empty()
        && !domain.contains('@')
        && domain
            .char_indices()
            .any(|(at, c)| c == '.' && at > 0 && at + 1 < domain.len())
}

/// What clients may show of a machine's name.
pub fn sanitize(reported: ReportedHost) -> ReportedHost {
    let name: String = reported
        .host_name
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(63)
        .collect();
    ReportedHost {
        host_name: if name.is_empty() {
            "unknown".into()
        } else {
            name
        },
        ..reported
    }
}

/// `hr_` and 16 to 64 base64url characters.
pub fn is_request_id(id: &str) -> bool {
    id.strip_prefix("hr_").is_some_and(|rest| {
        (16..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// Within the limits the contract puts on a machine's self-description.
pub fn reported_is_valid(reported: &ReportedHost) -> bool {
    let within = |text: &str, max| text.encode_utf16().count() <= max;
    within(&reported.host_name, 128)
        && within(&reported.platform, 32)
        && within(&reported.arch, 32)
        && within(&reported.version, 64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Text;

    #[test]
    fn addresses_follow_the_contract_pattern() {
        for good in ["a@b.co", "a.b@c.d.e", "a@b..c"] {
            assert!(is_address(good), "{good}");
        }
        for bad in ["a", "@b.co", "a@b", "a@.co", "a@b.", "a b@c.co", "a@b@c.co"] {
            assert!(!is_address(bad), "{bad}");
        }
        assert_eq!(address_digest(" A@B.co "), address_digest("a@b.co"));
    }

    #[test]
    fn a_reported_name_loses_everything_a_client_could_misread() {
        let text = |value| Text::new(value).unwrap();
        let reported = |host_name: &str| ReportedHost {
            host_name: host_name.into(),
            platform: text("linux"),
            arch: text("x64"),
            version: text("1"),
        };
        assert_eq!(
            sanitize(reported("dev\u{202e}-box 1")).host_name,
            "dev-box1"
        );
        assert_eq!(sanitize(reported("<>")).host_name, "unknown");
        assert_eq!(sanitize(reported(&"a".repeat(100))).host_name.len(), 63);
    }

    #[test]
    fn request_ids_have_one_shape() {
        assert!(is_request_id("hr_AAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!is_request_id("hr_short"));
        assert!(!is_request_id("AAAAAAAAAAAAAAAAAAAAAA"));
    }
}
