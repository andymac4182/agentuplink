#[path = "../../../crates/relay-napi/src/request_version.rs"]
mod request_version;

use request_version::{NodeVersion, RequestVersion, classify, from_node};

#[kani::proof]
fn node_version_categories_select_expected_protocol_version() {
    let category = match kani::any::<u8>() % 5 {
        0 => NodeVersion::Missing,
        1 => NodeVersion::Http10,
        2 => NodeVersion::Http11,
        3 => NodeVersion::Http2,
        _ => NodeVersion::Other,
    };
    let expected = match category {
        NodeVersion::Http10 => RequestVersion::Http10,
        NodeVersion::Http2 => RequestVersion::Http2,
        NodeVersion::Missing | NodeVersion::Http11 | NodeVersion::Other => RequestVersion::Http11,
    };

    assert_eq!(classify(category), expected);
    kani::cover!(category == NodeVersion::Missing);
    kani::cover!(category == NodeVersion::Http10);
    kani::cover!(category == NodeVersion::Http11);
    kani::cover!(category == NodeVersion::Http2);
    kani::cover!(category == NodeVersion::Other);
}

#[kani::proof]
fn known_node_http_version_spellings_are_classified() {
    assert_eq!(from_node(Some("1.0")), RequestVersion::Http10);
    assert_eq!(from_node(Some("1.1")), RequestVersion::Http11);
    assert_eq!(from_node(Some("2.0")), RequestVersion::Http2);
    kani::cover!(from_node(Some("1.0")) == RequestVersion::Http10);
    kani::cover!(from_node(Some("1.1")) == RequestVersion::Http11);
    kani::cover!(from_node(Some("2.0")) == RequestVersion::Http2);
}

#[kani::proof]
fn absent_and_representative_other_versions_default_to_http11() {
    assert_eq!(from_node(None), RequestVersion::Http11);
    assert_eq!(from_node(Some("3.0")), RequestVersion::Http11);
    assert_eq!(from_node(Some("2")), RequestVersion::Http11);
    assert_eq!(from_node(Some("")), RequestVersion::Http11);
    kani::cover!(from_node(None) == RequestVersion::Http11);
    kani::cover!(from_node(Some("3.0")) == RequestVersion::Http11);
    kani::cover!(from_node(Some("2")) == RequestVersion::Http11);
    kani::cover!(from_node(Some("")) == RequestVersion::Http11);
}
