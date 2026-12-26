//! Negotiated compression of HTTP body records.
//!
//! Both peers select the feature in HELLO and WELCOME. Each stream then needs
//! its own OPEN marker, so a service that did not ask for it is unaffected.

/// The peer can accept and send BODY_ZSTD records.
pub const HTTP_BODY_ZSTD_FEATURE: &str = "http-body-zstd-v2";
/// OPEN metadata: BODY_ZSTD is allowed on this HTTP stream.
pub const HTTP_BODY_ZSTD_KEY: &str = "http_body_zstd";
/// The only value of [`HTTP_BODY_ZSTD_KEY`].
pub const HTTP_BODY_ZSTD_V1: &str = "v1";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ControlMessage, Hello, Open, decode_control, encode_control};

    #[test]
    fn names_are_pinned_and_valid_on_the_wire() {
        assert_eq!(HTTP_BODY_ZSTD_FEATURE, "http-body-zstd-v2");
        assert_eq!(
            (HTTP_BODY_ZSTD_KEY, HTTP_BODY_ZSTD_V1),
            ("http_body_zstd", "v1")
        );

        let mut hello = Hello::new("m", "connector", 1, 0);
        hello.features.push(HTTP_BODY_ZSTD_FEATURE.into());
        let mut open = Open::new("m", "s", 1, 1, "op", "svc", "http", 1, 1);
        open.metadata
            .insert(HTTP_BODY_ZSTD_KEY.into(), HTTP_BODY_ZSTD_V1.into());
        for message in [ControlMessage::Hello(hello), ControlMessage::Open(open)] {
            let bytes = encode_control(&message).expect("valid message");
            assert_eq!(decode_control(&bytes).expect("round trip"), message);
        }
    }
}
