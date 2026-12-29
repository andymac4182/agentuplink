//! Fixed service route paths exposed by the HTTPS caller.

use std::fmt;

/// The fixed service URL families exposed by the relay.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ServiceRoute {
    /// MCP over `http-forward`.
    Mcp,
    /// ACP over `http-forward`.
    Acp,
    /// The filesystem descriptor/upgrade route.
    Files,
    /// Computer-use over `http-forward`.
    Computer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ServiceSuffix {
    HttpMcp,
    HttpAcp,
    Files,
    HttpComputer,
}

impl ServiceSuffix {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::HttpMcp => "http/mcp",
            Self::HttpAcp => "http/acp",
            Self::Files => "fs",
            Self::HttpComputer => "http/computer",
        }
    }
}

impl ServiceRoute {
    pub(crate) const fn suffix(self) -> ServiceSuffix {
        match self {
            Self::Mcp => ServiceSuffix::HttpMcp,
            Self::Acp => ServiceSuffix::HttpAcp,
            Self::Files => ServiceSuffix::Files,
            Self::Computer => ServiceSuffix::HttpComputer,
        }
    }
}

/// Build the fixed device/service route path. UUID validation remains at the
/// caller boundary; these display values are already validated identifiers.
pub(crate) fn service_path(
    device_id: impl fmt::Display,
    service_id: impl fmt::Display,
    route: ServiceRoute,
) -> String {
    format!(
        "/v1/devices/{device_id}/services/{service_id}/{}",
        route.suffix().as_str()
    )
}
