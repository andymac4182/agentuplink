//! Pure decisions shared by ACP session option handling and its proof suite.

/// How one connection handles a `configOptions` field on `session/new`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetupOptionsAdmission<T> {
    /// The request omitted `configOptions`; no capability is required.
    Omitted,
    /// This connection advertised support; validate the supplied value.
    Validate(T),
    /// The request supplied `configOptions` without this connection's support.
    RefuseUnadvertised,
}

/// Decide whether the connection may validate a supplied setup value.
pub(crate) fn setup_options_admission<T>(
    advertised: bool,
    config_options: Option<T>,
) -> SetupOptionsAdmission<T> {
    match (advertised, config_options) {
        (_, None) => SetupOptionsAdmission::Omitted,
        (true, Some(config_options)) => SetupOptionsAdmission::Validate(config_options),
        (false, Some(_)) => SetupOptionsAdmission::RefuseUnadvertised,
    }
}

/// Parse and select only the agent's applied `session/new` values.
///
/// The closure is not called for a connection that did not advertise options,
/// keeping response parsing lazy and preventing request values from becoming
/// a fallback result.
pub(crate) fn select_applied_options<T>(
    advertised: bool,
    parse_agent_response: impl FnOnce() -> Option<T>,
) -> Option<T> {
    if advertised {
        parse_agent_response()
    } else {
        None
    }
}
