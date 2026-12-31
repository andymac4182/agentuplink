//! Reusable real-resource fixtures and acceptance checks for Agent Tunnel.
//! The acceptance command exercises the production relay, catalog and client
//! through authenticated sockets using isolated synthetic test identities.

#![forbid(unsafe_code)]
// Unix-only by declaration, except the fixture subset: see `src/entry.rs`.
// The harness itself (processes, sockets, Redis, the acceptance command) is
// `#[cfg(unix)]` item by item.  What compiles everywhere is what the E1-17
// Electron gate needs on Windows: the synthetic PKI, OIDC issuer and catalog
// topology, the addon package layout and the asar writer.  Those modules
// hold helpers only the Unix-only modules call, hence the allowance.
#![cfg_attr(not(unix), allow(dead_code))]

#[cfg(unix)]
pub mod acceptance;
#[cfg(unix)]
pub mod admission;
/// A minimal asar archive writer for the packaged Electron gate (E1-17).
pub mod asar;
#[cfg(unix)]
mod c11_capture;
#[cfg(unix)]
pub mod cloudfront;
#[cfg(unix)]
pub mod cluster_acceptance;
#[cfg(unix)]
pub mod cluster_fixture;
#[cfg(unix)]
pub mod cluster_transport;
#[cfg(unix)]
pub mod http_proxy;
/// The gate-4 owner-relay fixture hold (harness only, gate 5).
#[cfg(unix)]
pub mod http_relay_hold;
#[cfg(unix)]
pub mod m2_acceptance;
#[cfg(all(unix, feature = "masque"))]
pub mod masque;
#[cfg(unix)]
pub mod mcp_demo_client;
/// The client addon's npm package, assembled for a test (E1-09).
pub mod node_addon;
#[cfg(unix)]
pub mod peer;
#[cfg(unix)]
pub mod peer_fragmentation;
#[cfg(unix)]
pub mod peer_frames;
#[cfg(unix)]
pub mod production_cluster;
#[cfg(unix)]
pub mod protected_proxy;
#[cfg(unix)]
pub mod redis_cluster_local;
#[cfg(unix)]
#[doc(hidden)]
pub mod redis_fixture;
#[cfg(unix)]
pub mod redis_lane_restart;
#[cfg(unix)]
pub mod redis_restart;
#[cfg(unix)]
pub mod redis_tls;
/// M6-C200: the shared TypeScript client against a real over-limit listener.
#[cfg(unix)]
pub mod ts_connection_limit;

/// The catalog profile identifier of the synthetic gate-3/4 `http-forward`
/// fixture service.  It is not an application profile a production relay
/// can be configured to serve.
pub const FIXTURE_HTTP_FORWARD_PROFILE: &str = "fixture-http-forward";

#[cfg(unix)]
pub use production_cluster::{
    LateResponseEvidence, PublicAbandonedUpgradeEvidence, validate_late_response_evidence,
    validate_public_abandoned_upgrade_evidence, verify_public_abandoned_upgrade,
    verify_side_effect_late,
};

#[cfg(unix)]
mod database;
mod error;
#[cfg(unix)]
mod fanout_proxy;
mod fixture;
#[cfg(unix)]
mod harness;
mod oidc;
mod pki;
#[cfg(unix)]
mod process;
#[cfg(unix)]
mod proxy;

#[cfg(unix)]
pub use cluster_fixture::ClusterFixture;
#[cfg(unix)]
pub use database::{RedisLease, RedisLeaseOptions};
pub use error::{HarnessError, Result};
#[cfg(unix)]
pub use fanout_proxy::{
    FanoutConnection, FanoutProxy, FanoutProxyConfig, FanoutProxyDiagnostics, FanoutProxyHandle,
    FanoutRouteFault, FanoutRouteFlow, TcpFanoutProxy, TcpFanoutProxyConfig, TcpFanoutProxyHandle,
};
pub use fixture::{
    ConsumerFixture, DeviceFixture, FixtureTopology, PrincipalFixture, SharedFixtureIdentity,
    TenantFixture,
};
#[cfg(unix)]
pub use harness::{Harness, HarnessOptions, MCP_GATE_SERVICES, McpServiceFixture, RunningHarness};
pub use oidc::{OidcClaims, OidcFixture, OidcTokenOptions, RsaFixtureKey};
pub use pki::{
    CertificateAlgorithm, CertificateAuthority, CertificateMaterial, CertificateProfile,
    CertificateRole, FixturePki, Validity,
};
#[cfg(unix)]
pub use process::{ManagedProcess, ProcessSpec, built_binary_path};
#[cfg(unix)]
pub use proxy::{
    ConnectionId, Direction, FaultAction, FaultRule, FaultScript, ProxyConfig, ProxyConnection,
    ProxyDiagnostics, ProxyHandle, ProxyStats, TcpProxy,
};

/// Return the process status used by acceptance-command entrypoints.
///
/// Keeping this pure status mapping in the shared harness crate lets the
/// validator regression tests exercise the exact boundary used by the binary
/// without launching an external Redis/relay fixture.  The command still
/// owns printing its bounded, payload-free diagnostic.
#[doc(hidden)]
pub fn acceptance_command_exit_code<T>(
    result: &std::result::Result<T, HarnessError>,
) -> std::process::ExitCode {
    match result {
        Ok(_) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}

/// The maximum authorization snapshot age required by the M1 design.
pub const AUTHORIZATION_SNAPSHOT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(5);

/// The five device fixture identities used by the M1 multi-tenant gate.
pub const M1_DEVICE_COUNT: usize = 5;

#[cfg(all(test, unix))]
pub(crate) mod acceptance_test_support {
    use super::{HarnessError, acceptance_command_exit_code};

    const MAX_DIAGNOSTIC_BYTES: usize = 4 * 1024;

    /// Assert the same nonzero status and redaction boundary used by the CLI
    /// for a deliberately incomplete evidence value.
    pub(crate) fn assert_rejected<T>(
        result: std::result::Result<T, HarnessError>,
        expected_field: &str,
    ) {
        let diagnostic = assert_failed(result);
        assert!(
            diagnostic.contains(expected_field),
            "{expected_field} missing from bounded diagnostic: {diagnostic}"
        );
    }

    pub(crate) fn assert_failed<T>(result: std::result::Result<T, HarnessError>) -> String {
        let diagnostic = result
            .as_ref()
            .err()
            .expect("incomplete evidence unexpectedly passed")
            .to_string();
        assert_eq!(
            acceptance_command_exit_code(&result),
            std::process::ExitCode::FAILURE,
            "an incomplete mandatory gate must reach the nonzero CLI path"
        );
        assert!(
            diagnostic.len() <= MAX_DIAGNOSTIC_BYTES,
            "acceptance diagnostic exceeded its bound: {} bytes",
            diagnostic.len()
        );
        for secret in ["fixture-secret-token", "private-key-pem", "bearer-token"] {
            assert!(
                !diagnostic.contains(secret),
                "acceptance diagnostic leaked a secret marker: {secret}"
            );
        }
        diagnostic
    }
}
