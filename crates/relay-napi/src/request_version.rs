//! Classification of the Node HTTP version string before it enters a relay request.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RequestVersion {
    Http10,
    Http11,
    Http2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NodeVersion {
    Missing,
    Http10,
    Http11,
    Http2,
    Other,
}

/// Node reports these HTTP/1.x and HTTP/2 values for ordinary requests. An
/// absent or unrecognized value follows the existing HTTP/1.1 fallback.
pub(super) fn from_node(reported: Option<&str>) -> RequestVersion {
    let version = match reported {
        None => NodeVersion::Missing,
        Some("1.0") => NodeVersion::Http10,
        Some("1.1") => NodeVersion::Http11,
        Some("2.0") => NodeVersion::Http2,
        Some(_) => NodeVersion::Other,
    };
    classify(version)
}

/// Map the finite input classes to the version the relay request builder uses.
pub(super) fn classify(version: NodeVersion) -> RequestVersion {
    match version {
        NodeVersion::Http10 => RequestVersion::Http10,
        NodeVersion::Http2 => RequestVersion::Http2,
        NodeVersion::Missing | NodeVersion::Http11 | NodeVersion::Other => RequestVersion::Http11,
    }
}
