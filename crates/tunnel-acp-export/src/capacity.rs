//! Bounded connection admission for the ACP export.

/// ACP transport connections this export tracks at once.
///
/// **Copied from `tunnel_mcp_export::http_backend`'s session table (M3-04),
/// design and all, rather than re-derived.** Two caps, and the refusal is at
/// the door: a global cap bounds the export, and a per-principal cap of an
/// eighth of it prevents one principal from filling the table.
///
/// Nothing is evicted to make room. An ACP connection owns a child process,
/// so refusal happens before the child is spawned.
pub const MAX_TRACKED_CONNECTIONS: usize = 256;

/// Connections one principal may hold at once.
pub const MAX_CONNECTIONS_PER_BINDING: usize = MAX_TRACKED_CONNECTIONS / 8;

/// Whether an export holding `live` connections, of which `held` belong to the
/// principal asking, may open one more.
#[must_use]
pub const fn admits(live: usize, held: usize) -> bool {
    live < MAX_TRACKED_CONNECTIONS && held < MAX_CONNECTIONS_PER_BINDING
}
