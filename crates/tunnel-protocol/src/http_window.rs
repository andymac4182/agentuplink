//! Negotiated HTTP forwarding windows.
//!
//! The standard value deliberately remains the v1 128 KiB grant.  Larger
//! values are selected only when both the existing split-window capability and
//! one unambiguous v2 capability are present.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{HTTP_WINDOW_CAPS, HTTP_WINDOW_SPLIT_FEATURE};

const MAX_512K_FEATURE: &str = "http-window-max-512k-v2";
const MAX_1024K_FEATURE: &str = "http-window-max-1024k-v2";
/// Separate opt-in for the larger aggregate credit pool.  This is intentionally
/// orthogonal to the per-stream ceiling: existing 512/1024 KiB peers keep the
/// 20 MiB pool unless both sides explicitly advertise this capability.
pub const HTTP_WINDOW_LARGE_POOL_FEATURE: &str = "http-window-pool-32m-v1";
/// Separate opt-in for [`HttpWindow::FRAMED_MIB1_BYTES`]. It is valid only
/// inside the complete small-256 profile. Its name is outside the `max` family
/// because older peers treat an unknown ceiling there as a conflict.
pub const HTTP_WINDOW_FRAMING_FEATURE: &str = "http-window-framing-64k-v1";
/// The owner can raise one reply's credit to [`HttpWindow::GROWN_BYTES`]
/// after its head declares a larger body. Valid only inside small-256.
pub const HTTP_RESPONSE_GROWTH_FEATURE: &str = "http-response-growth-4m-v1";
/// The exit keeps [`crate::sequence::MAX_REPLAY_FRAMES`] unconfirmed frames of
/// an HTTP or 9P stream whatever its window is, so the owner may confirm
/// several with one ACK. An exit without it can keep as few as four and stops
/// until each is confirmed. Said in HELLO alone: it asks for nothing back.
pub const ACKS_TOGETHER_FEATURE: &str = "acks-together-v1";

/// One of the bounded HTTP forwarding window profiles.
///
/// The enum order is the wire-size order, so `Ord` can safely be used when a
/// local ceiling and a peer ceiling are combined.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum HttpWindow {
    /// The backwards-compatible v1 window.
    #[default]
    Standard,
    /// A 512 KiB extended window.
    KiB512,
    /// A 1 MiB extended window.
    MiB1,
}

impl HttpWindow {
    /// The queue size used by the matched relay profile.
    pub const RELAY_QUEUE_BYTES: usize = 64 * 1024 * 1024;
    /// The queue size used by the matched exit profile.
    pub const EXIT_QUEUE_BYTES: usize = 128 * 1024 * 1024;
    /// The aggregate pool used by the separately negotiated delayed-link
    /// profile.  The ordinary extended profile remains at 20 MiB.
    pub const LARGE_POOL_BYTES: usize = 32 * 1024 * 1024;

    /// A 1 MiB grant with room for the head, record headers and END. At
    /// exactly 1 MiB a 1 MiB body always waits one more round trip for credit.
    pub const FRAMED_MIB1_BYTES: usize = Self::MIB1_BYTES + 64 * 1024;

    /// The most unacknowledged reply bytes one grown stream can hold. At
    /// 64 KiB per frame this is half of the replay table.
    pub const GROWN_BYTES: usize = 4 * Self::MIB1_BYTES;

    const STANDARD_BYTES: usize = 128 * 1024;
    const KIB512_BYTES: usize = 512 * 1024;
    const MIB1_BYTES: usize = 1024 * 1024;

    /// Whether this is the backwards-compatible profile.
    #[must_use]
    pub fn is_standard(&self) -> bool {
        matches!(self, Self::Standard)
    }

    /// The initial byte credit represented by this profile.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Standard => Self::STANDARD_BYTES,
            Self::KiB512 => Self::KIB512_BYTES,
            Self::MiB1 => Self::MIB1_BYTES,
        }
    }

    /// The largest grant once the framing capability has been settled.
    #[must_use]
    pub const fn ceiling(self, framing: bool) -> usize {
        match self {
            Self::MiB1 if framing => Self::FRAMED_MIB1_BYTES,
            _ => self.bytes(),
        }
    }

    /// The v2 HELLO/WELCOME capability for an extended profile.
    #[must_use]
    pub const fn feature(self) -> Option<&'static str> {
        match self {
            Self::Standard => None,
            Self::KiB512 => Some(MAX_512K_FEATURE),
            Self::MiB1 => Some(MAX_1024K_FEATURE),
        }
    }

    /// Select the largest profile permitted by this relay and one peer HELLO.
    ///
    /// `http-window-split-v1` remains mandatory.  Existing v1 small caps are
    /// deliberately incompatible with the v2 profile, as are duplicate or
    /// conflicting v2 ceilings.  Any of those cases falls back to Standard.
    #[must_use]
    pub fn select(self, hello: &[String]) -> Self {
        if self.is_standard()
            || !hello
                .iter()
                .any(|feature| feature == HTTP_WINDOW_SPLIT_FEATURE)
            || has_small_cap(hello)
        {
            return Self::Standard;
        }
        let Ok(Some(peer)) = one_high_cap(hello) else {
            return Self::Standard;
        };
        self.min(peer)
    }

    /// Accept a profile named by a peer WELCOME under this exit's local cap.
    ///
    /// A WELCOME without an extended capability is the old peer and therefore
    /// means Standard.  An extended capability above the local ceiling, or an
    /// ambiguous/conflicting capability set, is rejected so the caller cannot
    /// accidentally run with mismatched sequence limits.
    #[must_use]
    pub fn accepted(self, welcome: &[String]) -> Option<Self> {
        let peer = match one_high_cap(welcome) {
            Ok(Some(peer)) => peer,
            Ok(None) => return Some(Self::Standard),
            Err(()) => return None,
        };
        // A v1 cap may be used by an old peer, but cannot be combined with a
        // v2 profile.  A positive v2 profile also requires the existing split
        // capability; legacy WELCOMEs normally omit it and stay Standard.
        if has_small_cap(welcome)
            || !welcome
                .iter()
                .any(|feature| feature == HTTP_WINDOW_SPLIT_FEATURE)
        {
            return None;
        }
        (peer <= self).then_some(peer)
    }

    /// Whether `features` explicitly selects the larger aggregate pool for
    /// this already-negotiated per-stream ceiling.
    ///
    /// The pool capability is deliberately separate from the 512/1024 KiB
    /// ceiling.  An absent capability keeps the existing 20 MiB pool, and a
    /// duplicate capability is treated as ambiguous and therefore disabled.
    #[must_use]
    pub fn large_pool_selected(self, features: &[String]) -> bool {
        !self.is_standard()
            && self.select(features) == self
            && features
                .iter()
                .filter(|feature| feature.as_str() == HTTP_WINDOW_LARGE_POOL_FEATURE)
                .count()
                == 1
    }

    /// Whether an OPEN's two initial credits fit this selected profile.
    ///
    /// Standard (and the low-credit fallback of an extended profile) accepts
    /// any positive pair no larger than 128 KiB.  Extended grants above that
    /// boundary must be symmetric and one of the protocol's discrete sizes.
    #[must_use]
    pub fn allows_open(self, send: u64, receive: u64) -> bool {
        const STANDARD: u64 = 128 * 1024;
        if send == 0 || receive == 0 {
            return false;
        }
        if send <= STANDARD && receive <= STANDARD {
            return true;
        }
        if self.is_standard() || send != receive {
            return false;
        }
        send.is_power_of_two() && send <= self.bytes() as u64
    }

    /// [`Self::allows_open`] for a session that settled the framing
    /// capability. It adds exactly one symmetric grant.
    #[must_use]
    pub fn allows_open_with(self, framing: bool, send: u64, receive: u64) -> bool {
        self.allows_open(send, receive)
            || (framing
                && self == Self::MiB1
                && send == receive
                && send == Self::FRAMED_MIB1_BYTES as u64)
    }

    const fn from_kib(kib: u16) -> Option<Self> {
        match kib {
            128 => Some(Self::Standard),
            512 => Some(Self::KiB512),
            1024 => Some(Self::MiB1),
            _ => None,
        }
    }

    fn as_kib(self) -> u16 {
        u16::try_from(self.bytes() / 1024).expect("HTTP window sizes fit in u16 KiB")
    }
}

impl Serialize for HttpWindow {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u16(self.as_kib())
    }
}

impl<'de> Deserialize<'de> for HttpWindow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let kib = u16::deserialize(deserializer)?;
        Self::from_kib(kib)
            .ok_or_else(|| D::Error::custom(format!("unsupported HTTP window: {kib} KiB")))
    }
}

fn has_small_cap(features: &[String]) -> bool {
    features.iter().any(|feature| {
        HTTP_WINDOW_CAPS
            .iter()
            .any(|(capability, _)| feature == capability)
    })
}

fn one_high_cap(features: &[String]) -> Result<Option<HttpWindow>, ()> {
    let mut selected = None;
    for feature in features {
        let candidate = if feature == MAX_512K_FEATURE {
            Some(HttpWindow::KiB512)
        } else if feature == MAX_1024K_FEATURE {
            Some(HttpWindow::MiB1)
        } else if feature.starts_with("http-window-max-") && feature.ends_with("-v2") {
            // Unknown future positive ceilings must not accidentally enable a
            // profile whose byte limit this crate does not know.
            return Err(());
        } else {
            None
        };
        let Some(candidate) = candidate else {
            continue;
        };
        if selected.replace(candidate).is_some() {
            return Err(());
        }
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn profiles_are_ordered_by_wire_size_and_serialize_as_kib() {
        assert!(HttpWindow::Standard < HttpWindow::KiB512);
        assert!(HttpWindow::KiB512 < HttpWindow::MiB1);
        assert_eq!(HttpWindow::default(), HttpWindow::Standard);
        assert_eq!(HttpWindow::Standard.bytes(), 128 * 1024);
        assert_eq!(HttpWindow::KiB512.bytes(), 512 * 1024);
        assert_eq!(HttpWindow::MiB1.bytes(), 1024 * 1024);
        assert_eq!(HttpWindow::RELAY_QUEUE_BYTES, 64 * 1024 * 1024);
        assert_eq!(HttpWindow::EXIT_QUEUE_BYTES, 128 * 1024 * 1024);
        assert_eq!(HttpWindow::LARGE_POOL_BYTES, 32 * 1024 * 1024);
        assert_eq!(HTTP_WINDOW_LARGE_POOL_FEATURE, "http-window-pool-32m-v1");
        assert_eq!(HttpWindow::Standard.feature(), None);
        assert_eq!(
            HttpWindow::KiB512.feature(),
            Some("http-window-max-512k-v2")
        );
        assert_eq!(HttpWindow::MiB1.feature(), Some("http-window-max-1024k-v2"));
        assert_eq!(serde_json::to_string(&HttpWindow::Standard).unwrap(), "128");
        assert_eq!(serde_json::to_string(&HttpWindow::KiB512).unwrap(), "512");
        assert_eq!(serde_json::to_string(&HttpWindow::MiB1).unwrap(), "1024");
        assert_eq!(
            serde_json::from_str::<HttpWindow>("128").unwrap(),
            HttpWindow::Standard
        );
        for value in [128, 512, 1024] {
            let encoded = value.to_string();
            assert_eq!(
                serde_json::from_str::<HttpWindow>(&encoded)
                    .unwrap()
                    .as_kib() as u32,
                value
            );
        }
        for value in [0, 256, 2048, 65_536] {
            assert!(serde_json::from_str::<HttpWindow>(&value.to_string()).is_err());
        }
    }

    #[test]
    fn select_requires_split_and_one_positive_v2_cap() {
        let split = HTTP_WINDOW_SPLIT_FEATURE;
        assert_eq!(
            HttpWindow::MiB1.select(&features(&[split, "http-window-max-512k-v2"])),
            HttpWindow::KiB512
        );
        assert_eq!(
            HttpWindow::KiB512.select(&features(&[split, "http-window-max-1024k-v2"])),
            HttpWindow::KiB512
        );
        assert_eq!(
            HttpWindow::MiB1.select(&features(&["http-window-max-1024k-v2"])),
            HttpWindow::Standard
        );
        assert_eq!(
            HttpWindow::MiB1.select(&features(&[
                split,
                "http-window-max-64k-v1",
                "http-window-max-512k-v2",
            ])),
            HttpWindow::Standard
        );
        for items in [
            vec![split, "http-window-max-512k-v2", "http-window-max-512k-v2"],
            vec![split, "http-window-max-512k-v2", "http-window-max-1024k-v2"],
            vec![split, "http-window-max-2048k-v2"],
            vec![split],
        ] {
            assert_eq!(
                HttpWindow::MiB1.select(&features(&items)),
                HttpWindow::Standard
            );
        }
    }

    #[test]
    fn accepted_is_backward_compatible_but_rejects_above_local_and_conflicts() {
        assert_eq!(HttpWindow::MiB1.accepted(&[]), Some(HttpWindow::Standard));
        assert_eq!(
            HttpWindow::MiB1.accepted(&features(&[
                HTTP_WINDOW_SPLIT_FEATURE,
                "http-window-max-512k-v2",
            ])),
            Some(HttpWindow::KiB512)
        );
        assert_eq!(
            HttpWindow::MiB1.accepted(&features(&["http-window-max-512k-v2"])),
            None
        );
        assert_eq!(
            HttpWindow::KiB512.accepted(&features(&[
                HTTP_WINDOW_SPLIT_FEATURE,
                "http-window-max-1024k-v2",
            ])),
            None
        );
        assert_eq!(
            HttpWindow::Standard.accepted(&features(&[
                HTTP_WINDOW_SPLIT_FEATURE,
                "http-window-max-512k-v2",
            ])),
            None
        );
        assert_eq!(
            HttpWindow::MiB1.accepted(&features(&[
                HTTP_WINDOW_SPLIT_FEATURE,
                "http-window-max-512k-v2",
                "http-window-max-1024k-v2",
            ])),
            None
        );
        assert_eq!(
            HttpWindow::MiB1.accepted(&features(&[
                HTTP_WINDOW_SPLIT_FEATURE,
                "http-window-max-64k-v1",
                "http-window-max-512k-v2",
            ])),
            None
        );
        assert_eq!(
            HttpWindow::MiB1.accepted(&features(&[
                HTTP_WINDOW_SPLIT_FEATURE,
                "http-window-max-2048k-v2",
            ])),
            None
        );
    }

    #[test]
    fn large_pool_requires_one_matching_explicit_capability() {
        let split = HTTP_WINDOW_SPLIT_FEATURE;
        let pool = HTTP_WINDOW_LARGE_POOL_FEATURE;
        let selected = features(&[split, "http-window-max-1024k-v2", pool]);
        assert!(HttpWindow::MiB1.large_pool_selected(&selected));
        assert!(HttpWindow::KiB512.large_pool_selected(&selected));
        assert!(!HttpWindow::Standard.large_pool_selected(&selected));

        for items in [
            vec![split, "http-window-max-1024k-v2"],
            vec![split, pool],
            vec![split, "http-window-max-1024k-v2", pool, pool],
            vec!["http-window-max-1024k-v2", pool],
        ] {
            assert!(!HttpWindow::MiB1.large_pool_selected(&features(&items)));
        }
    }

    #[test]
    fn open_validation_preserves_low_credit_fallback_and_requires_symmetric_high_credit() {
        let low = 128 * 1024;
        assert!(HttpWindow::Standard.allows_open(1, 1));
        assert!(HttpWindow::Standard.allows_open(low, low / 2));
        assert!(!HttpWindow::Standard.allows_open(0, low));
        assert!(!HttpWindow::Standard.allows_open(low + 1, low));

        assert!(HttpWindow::KiB512.allows_open(low, low / 2));
        assert!(HttpWindow::KiB512.allows_open(256 * 1024, 256 * 1024));
        assert!(HttpWindow::KiB512.allows_open(512 * 1024, 512 * 1024));
        assert!(!HttpWindow::KiB512.allows_open(1024 * 1024, 1024 * 1024));
        assert!(!HttpWindow::KiB512.allows_open(512 * 1024, 256 * 1024));

        for size in [128 * 1024, 256 * 1024, 512 * 1024, 1024 * 1024] {
            assert!(HttpWindow::MiB1.allows_open(size, size));
        }
        assert!(!HttpWindow::MiB1.allows_open(1024 * 1024, 512 * 1024));
        assert!(!HttpWindow::MiB1.allows_open(2 * 1024 * 1024, 2 * 1024 * 1024));

        let framed = HttpWindow::FRAMED_MIB1_BYTES as u64;
        assert_eq!(framed, 1088 * 1024);
        assert!(HttpWindow::MiB1.allows_open_with(true, framed, framed));
        assert!(HttpWindow::MiB1.allows_open_with(true, 1024 * 1024, 1024 * 1024));
        assert!(!HttpWindow::MiB1.allows_open_with(false, framed, framed));
        assert!(!HttpWindow::MiB1.allows_open_with(true, framed, 1024 * 1024));
        assert!(!HttpWindow::MiB1.allows_open_with(true, framed - 1, framed - 1));
        assert!(!HttpWindow::KiB512.allows_open_with(true, framed, framed));
        assert_eq!(HttpWindow::KiB512.ceiling(true), 512 * 1024);
        assert_eq!(HttpWindow::MiB1.ceiling(false), 1024 * 1024);
        assert_eq!(HttpWindow::MiB1.ceiling(true) as u64, framed);
        // Older peers must keep recognising the 1 MiB ceiling beside it.
        let offer = features(&[
            HTTP_WINDOW_SPLIT_FEATURE,
            "http-window-max-1024k-v2",
            HTTP_WINDOW_FRAMING_FEATURE,
        ]);
        assert_eq!(HttpWindow::MiB1.select(&offer), HttpWindow::MiB1);
    }
}
