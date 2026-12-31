//! Local, read-only supervisor status IPC (task row M6-06).
//!
//! `tunnel-exit-node connect` is the supervisor. It listens on one Unix socket
//! per profile and answers two requests. `status` returns a redacted
//! snapshot; `tunnel-exit-node status` and `tunnel-exit-node doctor` read it.
//! `disconnect` (task row M0-03, coordinator decision 2026-09-28) delivers
//! one stop request to the supervisor, which then takes **the same orderly
//! stop path SIGTERM takes**, with the same bounds; it is answered with the
//! snapshot as it stood. That is the only request that changes anything, and
//! it grants nothing new: the socket sits in the owner-only (`0700`)
//! credential directory and admits only this UID, so anyone who can reach
//! it can already read the client's private key. `credentials renew` remains
//! unimplemented.
//!
//! **Authorization is the same user, checked three ways.** The socket is
//! created in a directory that must be owned by this user and writable by no
//! one else, and is set to `0600`; the server compares every accepted peer's
//! kernel-reported UID (`SO_PEERCRED` / `getpeereid`, through
//! `tokio::net::UnixStream::peer_cred`) with its own effective UID and closes
//! any other peer without a byte; and the reader refuses a socket that is not
//! owned by it, is readable or writable by anyone else, or whose listening
//! peer is another UID -- so a planted socket cannot impersonate the
//! supervisor either. No unsafe code: the UID comes from `rustix`'s safe
//! `geteuid`, and the peer credential from `tokio`.
//!
//! **The endpoint** is `[supervisor] ipc_path` when set, else
//! `supervisor.sock` beside the client key. That is the recommendation task
//! row M0-03 recorded (options (c) with (a)), applied by default pending owner
//! confirmation (2026-09-25).
//!
//! **The profile lock is an exclusive `flock` on `supervisor.lock`** (the
//! socket path with its extension replaced by `lock`), opened `O_NOFOLLOW`,
//! mode `0600`, owned by this user, and held for the supervisor's whole life
//! (`ProfileLock`). The kernel releases it when the process ends, however
//! it ends, so a SIGKILLed supervisor never leaves a stale lock. Probing,
//! unlinking and binding the socket happen only while it is held, so two
//! supervisors starting together cannot both decide a socket is stale and
//! both bind (task row M6-C132, the M6-06 review). A second supervisor meets
//! the lock and exits `9` `SUPERVISOR_RUNNING`; one that cannot take the lock
//! for any other reason refuses to start too (fail closed). A socket file
//! nobody listens on is a stale leftover of a killed supervisor and is
//! replaced; one a live listener answers (a supervisor from before the lock)
//! is `SUPERVISOR_RUNNING` as well.
//!
//! **Redaction is by construction.** [`SupervisorStatus`](crate::supervisor_ipc::SupervisorStatus) holds identifiers,
//! phases, counters, deadlines, a certificate expiry and export names and
//! kinds. It has no field that can hold a path, an endpoint, certificate or
//! key material, a ticket, a token, a canary or payload bytes, and its error
//! field is a closed diagnostic code rather than a message.

use std::{path::Path, time::Duration};
// Used only by the Unix transport below; Windows has no supervisor IPC.
#[cfg(unix)]
use std::{io, path::PathBuf};

use serde::{Deserialize, Serialize};

/// The status request, one line.
pub const STATUS_REQUEST: &str = "status";
/// The disconnect request, one line (M0-03).
pub const DISCONNECT_REQUEST: &str = "disconnect";
/// A request longer than this is refused unread.
pub const MAX_REQUEST_BYTES: usize = 64;
/// A response longer than this is refused by the reader.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Every read, write and connect on the socket is bounded by this.
pub const IPC_IO_TIMEOUT: Duration = Duration::from_secs(2);
/// `sun_path` holds 104 bytes on macOS and 108 on Linux, both including the
/// terminating NUL; the smaller bound is enforced everywhere so a profile
/// behaves the same on both.
pub const MAX_SOCKET_PATH_BYTES: usize = 103;
/// The reason an authorized supervisor that closed without answering is
/// reported with. `disconnect` reads it as a supervisor shutting down.
/// Platform-independent, so `main.rs` compiles where there is no IPC.
pub const CLOSED_UNANSWERED: &str = "the supervisor closed the connection without answering";
/// Schema version of [`SupervisorStatus`] and its response envelope.
pub const IPC_SCHEMA_VERSION: u8 = 1;

/// Why a supervisor IPC operation failed. Every variant maps to one closed
/// diagnostic code and carries no path, peer data or OS error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcError {
    /// No supervisor is listening: no socket file, or a stale one.
    Absent,
    /// Another supervisor for this profile is already listening.
    Busy,
    /// The socket, its directory or its peer failed the same-user check.
    Unauthorized(&'static str),
    /// The socket path is longer than `sun_path` allows.
    PathTooLong,
    /// The supervisor did not answer within [`IPC_IO_TIMEOUT`].
    Timeout,
    /// The answer was not a bounded, well-formed status response.
    Malformed,
    /// A local I/O failure other than the above.
    Io(&'static str),
    /// The profile lock could not be taken for a reason other than another
    /// supervisor holding it (a missing directory, an I/O error).
    LockFailed(&'static str),
    /// This platform has no supervisor IPC (not Unix).
    Unsupported,
}

impl IpcError {
    /// The stable diagnostic code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Absent => "SUPERVISOR_ABSENT",
            Self::Busy => "SUPERVISOR_RUNNING",
            Self::Unauthorized(_) => "IPC_UNAUTHORIZED",
            Self::PathTooLong => "IPC_PATH_TOO_LONG",
            Self::Timeout => "IPC_TIMEOUT",
            Self::Malformed => "IPC_MALFORMED",
            Self::Io(_) => "IPC_IO_ERROR",
            Self::LockFailed(_) => "SUPERVISOR_LOCK_FAILED",
            Self::Unsupported => "IPC_UNSUPPORTED",
        }
    }
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => formatter.write_str(
                "no supervisor is running for this profile (start `tunnel-exit-node connect`)",
            ),
            Self::Busy => formatter
                .write_str("another tunnel-exit-node connect is already supervising this profile"),
            Self::Unauthorized(reason) => {
                write!(formatter, "local supervisor IPC refused: {reason}")
            }
            Self::PathTooLong => write!(
                formatter,
                "the supervisor socket path is longer than {MAX_SOCKET_PATH_BYTES} bytes; \
                 set a shorter [supervisor] ipc_path"
            ),
            Self::Timeout => write!(
                formatter,
                "the supervisor did not answer within {} s",
                IPC_IO_TIMEOUT.as_secs()
            ),
            Self::Malformed => formatter.write_str("the supervisor's answer was malformed"),
            Self::Io(reason) => write!(formatter, "local supervisor IPC failed: {reason}"),
            Self::LockFailed(reason) => {
                write!(
                    formatter,
                    "the profile's supervisor lock could not be taken: {reason}"
                )
            }
            Self::Unsupported => {
                formatter.write_str("supervisor IPC is not supported on this platform")
            }
        }
    }
}

impl std::error::Error for IpcError {}

/// The negotiated-by-configuration rotation policy the supervisor runs with.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RotationPolicyStatus {
    pub interval_seconds: u64,
    pub handshake_timeout_seconds: u64,
    pub overlap_seconds: u64,
}

/// One configured export: its name and kind, nothing else.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportStatus {
    pub name: String,
    pub kind: String,
}

fn valid_owner_digest(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

// Apply the same identity contract when reading another supervisor's
// response. Do not echo an arbitrary string in text or JSON diagnostics.
fn deserialize_owner_digest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let id = Option::<String>::deserialize(deserializer)?;
    if id
        .as_deref()
        .is_some_and(|value| !valid_owner_digest(value))
    {
        return Err(serde::de::Error::custom("invalid owner digest"));
    }
    Ok(id)
}

/// The live session, copied from the connector actor's bounded snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub phase: String,
    pub session_id: Option<String>,
    /// The stock relay's opaque owner digest. Older supervisors omit it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_owner_digest"
    )]
    pub owner_id: Option<String>,
    pub epoch: Option<u64>,
    pub active_generation: Option<u64>,
    pub active_connection_id: Option<String>,
    pub candidate_generation: Option<u64>,
    pub candidate_connection_id: Option<String>,
    pub rotation_id: Option<String>,
    /// Includes ordinary rotation and recovery of a lost socket.
    pub rotations_completed: u64,
    /// Absent on older supervisors, which cannot prove how many socket
    /// replacements were scheduled rotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recoveries_completed: Option<u64>,
    /// Sockets of this session ended by the client's receive deadline.
    /// Added within schema version 1; an older supervisor omits it.
    #[serde(default)]
    pub socket_receive_timeouts: u64,
    /// Late DATA_READY messages this session ignored for a rotation
    /// candidate it had already closed.  Added within schema version 1; an
    /// older supervisor omits it.
    #[serde(default)]
    pub late_candidate_readiness_ignored: u64,
    /// RESETs this session had no need to send.  Added within schema version
    /// 1; an older supervisor omits it.
    #[serde(default)]
    pub unneeded_resets: u64,
    /// Filler exchanged on rotation candidates.  Added within schema version
    /// 1; an older supervisor omits it, and absent stays absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_warm: Option<crate::CandidateWarmCounts>,
    /// Size and pressure of the control writer queue.  Added within schema
    /// version 1; an older supervisor omits it, and absent stays absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_queue: Option<crate::ControlQueueCounts>,
    /// Compression of HTTP bodies inside the tunnel.  Added within schema
    /// version 1; absent stays absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_body_zstd: Option<crate::HttpBodyZstdCounts>,
    pub streams: usize,
    pub open_journal_entries: usize,
    pub emitted_sequences: u64,
    pub received_sequences: u64,
    pub drain_fences: usize,
    pub drain_acks: usize,
    /// See `ConnectionStatus::drain_wait_unknown_streams` (M6-C195).
    #[serde(default)]
    pub drain_wait_unknown_streams: usize,
    #[serde(default)]
    pub drain_wait_unknown_nonzero_streams: usize,
    #[serde(default)]
    pub drain_wait_below_fence_streams: usize,
    /// Ordered per-stream and per-direction cursors, immutable rotation
    /// fences and drain acknowledgements. Absent on an older supervisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_cursors: Option<crate::StreamCursorReport>,
    pub queue_frames: usize,
    pub queue_bytes: usize,
    pub replay_frames: usize,
    pub replay_bytes: usize,
    pub recovery_attempt: Option<u64>,
    pub recovery_attempt_deadline_ms: Option<u64>,
    pub recovery_episode_deadline_ms: Option<u64>,
    /// OPEN refusals this session sent, one key per fixed code in
    /// `tunnel_protocol::open_refusal::CODES`, zeros included (M7-C167,
    /// M7-C168).  Added within schema version 1, so `None` means "not
    /// reported": a supervisor from before M7-C168 omits it, and this reader
    /// keeps it omitted rather than printing zeros that would read as "no
    /// refusals".  A code this reader does not know is dropped, not kept and
    /// not an error: the label set is fixed, and a newer supervisor's extra
    /// code is reported by a reader of that version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_refusals_sent: Option<OpenRefusalsSent>,
}

/// [`crate::OpenRefusalCounts`] on the wire: `{"GOAWAY": n, ...}` with every
/// fixed code present, the same shape as `connect --json`'s
/// `open_refusals_sent`.  Only fixed labels and counts are representable.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenRefusalsSent(pub crate::OpenRefusalCounts);

impl Serialize for OpenRefusalsSent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter())
    }
}

impl<'de> Deserialize<'de> for OpenRefusalsSent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = OpenRefusalsSent;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map of OPEN refusal codes to counts")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut counts = crate::OpenRefusalCounts::default();
                // Bounded by the response limit (`MAX_RESPONSE_BYTES`).  An
                // unknown code is not stored: it is dropped, not an error.
                while let Some((code, count)) = map.next_entry::<String, u64>()? {
                    counts.set(&code, count);
                }
                Ok(OpenRefusalsSent(counts))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// Reuse an owned field while rebuilding a status snapshot. The remaining
/// counters are copied by struct update, so a new non-Copy field cannot be
/// forgotten when the snapshot grows.
pub(crate) fn refreshed<T: Clone + Default>(previous: &mut T, current: &T) -> T {
    previous.clone_from(current);
    std::mem::take(previous)
}

impl From<&crate::ConnectionStatus> for SessionStatus {
    fn from(status: &crate::ConnectionStatus) -> Self {
        let mut snapshot = Self::default();
        snapshot.refresh(status);
        snapshot
    }
}

impl SessionStatus {
    /// Update every field without allocating a new set of identifiers for
    /// every change to the counters.
    pub(crate) fn refresh(&mut self, status: &crate::ConnectionStatus) {
        *self = Self {
            phase: refreshed(&mut self.phase, &status.phase),
            session_id: refreshed(&mut self.session_id, &status.session_id),
            owner_id: status
                .owner_id
                .as_deref()
                .filter(|id| valid_owner_digest(id))
                .map(|id| {
                    let mut previous = self.owner_id.take().unwrap_or_default();
                    id.clone_into(&mut previous);
                    previous
                }),
            epoch: status.epoch,
            active_generation: status.active_generation,
            active_connection_id: refreshed(
                &mut self.active_connection_id,
                &status.active_connection_id,
            ),
            candidate_generation: status.candidate_generation,
            candidate_connection_id: refreshed(
                &mut self.candidate_connection_id,
                &status.candidate_connection_id,
            ),
            rotation_id: refreshed(&mut self.rotation_id, &status.rotation_id),
            rotations_completed: status.rotations_completed,
            recoveries_completed: Some(status.recoveries_completed),
            socket_receive_timeouts: status.socket_receive_timeouts,
            late_candidate_readiness_ignored: status.late_candidate_readiness_ignored,
            unneeded_resets: status.unneeded_resets,
            candidate_warm: Some(status.candidate_warm),
            control_queue: Some(status.control_queue),
            http_body_zstd: Some(status.http_body_zstd),
            streams: status.streams,
            open_journal_entries: status.open_journal_entries,
            emitted_sequences: status.emitted_sequences,
            received_sequences: status.received_sequences,
            drain_fences: status.drain_fences,
            drain_acks: status.drain_acks,
            drain_wait_unknown_streams: status.drain_wait_unknown_streams,
            drain_wait_unknown_nonzero_streams: status.drain_wait_unknown_nonzero_streams,
            drain_wait_below_fence_streams: status.drain_wait_below_fence_streams,
            stream_cursors: Some(status.stream_cursors),
            queue_frames: status.queue_frames,
            queue_bytes: status.queue_bytes,
            replay_frames: status.replay_frames,
            replay_bytes: status.replay_bytes,
            recovery_attempt: status.recovery_attempt,
            recovery_attempt_deadline_ms: status.recovery_attempt_deadline_ms,
            recovery_episode_deadline_ms: status.recovery_episode_deadline_ms,
            open_refusals_sent: Some(OpenRefusalsSent(status.open_refusals_sent)),
        };
    }
}

/// Counters the IPC server itself keeps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IpcCounters {
    /// Status requests answered.
    pub requests_served: u64,
    /// Connections closed unanswered because the peer was another UID.
    pub peers_refused: u64,
    /// Connections answered with `IPC_BAD_REQUEST`, or that timed out.
    pub bad_requests: u64,
    /// `disconnect` requests answered (M0-03). Added within schema version
    /// 1; a supervisor from before it omits the field, read as `0`.
    #[serde(default)]
    pub disconnects_requested: u64,
}

/// The supervisor's redacted status snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SupervisorStatus {
    /// The supervisor process.
    pub pid: u32,
    /// `starting`, `connecting`, `ready`, `backoff` or `stopping`.
    pub state: String,
    /// The profile's device label.
    pub device_id: String,
    /// Sessions that became ready in this process.
    pub sessions: u64,
    /// The reconnect attempt in progress or awaited, if any.
    pub attempt: Option<u32>,
    /// The backoff delay being waited, while `state` is `backoff`.
    pub retry_delay_ms: Option<u64>,
    /// The diagnostic code of the last session end, if any.
    pub last_error_code: Option<String>,
    /// The client certificate's `notAfter`, unix seconds.
    pub certificate_expires_at_unix: Option<i64>,
    pub rotation_policy: RotationPolicyStatus,
    pub exports: Vec<ExportStatus>,
    /// The live session, while one exists.
    pub session: Option<SessionStatus>,
    /// The IPC server's own counters, filled in when the answer is sent.
    pub ipc: IpcCounters,
    /// Device sockets, over every session of this process, that the client
    /// declared dead because nothing arrived on them for
    /// [`crate::DEVICE_SOCKET_RECEIVE_TIMEOUT`]: a slept machine, a changed
    /// network, a NAT that forgot the flow. Added within schema version 1; a
    /// supervisor from before it omits the field, read as `0`.
    #[serde(default)]
    pub socket_receive_timeouts: u64,
    /// `connection.tcp_slow_start = "until-loss"`, over every session of
    /// this process.  Added within schema version 1; absent with `"system"`
    /// and from an older supervisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_start: Option<crate::TcpStartCounts>,
}

/// The one-line answer on the socket.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub schema_version: u8,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<SupervisorStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(unix)]
fn check_path_length(path: &Path) -> Result<(), IpcError> {
    if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return Err(IpcError::PathTooLong);
    }
    Ok(())
}

/// Whether a peer UID may read the supervisor's status. Kept as a function so
/// the rule has one definition, used by the server and by its tests.
#[must_use]
pub fn peer_is_authorized(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        sync::{mpsc, watch},
    };
    use tokio_util::sync::CancellationToken;

    /// This process's effective UID.
    #[must_use]
    pub fn effective_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn check_directory(path: &Path, uid: u32) -> Result<(), IpcError> {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let metadata = std::fs::metadata(parent).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => IpcError::Io("the supervisor socket directory is missing"),
            _ => IpcError::Io("the supervisor socket directory is unreadable"),
        })?;
        if !metadata.is_dir() {
            return Err(IpcError::Io(
                "the supervisor socket directory is not a directory",
            ));
        }
        if metadata.uid() != uid {
            return Err(IpcError::Unauthorized(
                "the supervisor socket directory is owned by another user",
            ));
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(IpcError::Unauthorized(
                "the supervisor socket directory is writable by other users",
            ));
        }
        Ok(())
    }

    /// Check a socket file before trusting it, as the reader does.
    fn check_socket_file(path: &Path, uid: u32) -> Result<(), IpcError> {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => IpcError::Absent,
            _ => IpcError::Io("the supervisor socket is unreadable"),
        })?;
        if !metadata.file_type().is_socket() {
            return Err(IpcError::Unauthorized(
                "the supervisor socket path is not a socket",
            ));
        }
        if metadata.uid() != uid {
            return Err(IpcError::Unauthorized(
                "the supervisor socket is owned by another user",
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(IpcError::Unauthorized(
                "the supervisor socket is accessible to other users",
            ));
        }
        Ok(())
    }

    /// The profile lock file for a supervisor socket path.
    #[must_use]
    pub fn lock_path(socket: &Path) -> PathBuf {
        socket.with_extension("lock")
    }

    /// The exclusive profile lock, held for as long as this value lives.
    ///
    /// It is an open file description carrying a non-blocking exclusive
    /// `flock`; dropping it, or the process ending in any way, releases it.
    /// The lock file itself is never removed: unlinking a lock file lets a
    /// third process lock a new inode while the second still holds the old
    /// one.
    #[derive(Debug)]
    pub struct ProfileLock {
        _file: std::os::fd::OwnedFd,
        socket: PathBuf,
    }

    impl ProfileLock {
        /// Take the lock for the supervisor socket at `socket`, or say why
        /// not. Never blocks.
        pub fn acquire(socket: &Path) -> Result<Self, IpcError> {
            use rustix::fs::{FlockOperation, Mode, OFlags};
            let uid = effective_uid();
            check_directory(socket, uid).map_err(|error| match error {
                IpcError::Io(reason) => IpcError::LockFailed(reason),
                other => other,
            })?;
            let path = lock_path(socket);
            let file = rustix::fs::open(
                &path,
                OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|error| match error {
                rustix::io::Errno::LOOP => {
                    IpcError::Unauthorized("the supervisor lock is a symbolic link")
                }
                rustix::io::Errno::ACCESS | rustix::io::Errno::PERM => {
                    IpcError::Unauthorized("the supervisor lock is not accessible to this user")
                }
                _ => IpcError::LockFailed("the supervisor lock file could not be opened"),
            })?;
            let stat = rustix::fs::fstat(&file)
                .map_err(|_| IpcError::LockFailed("the supervisor lock file could not be read"))?;
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                != rustix::fs::FileType::RegularFile
            {
                return Err(IpcError::Unauthorized(
                    "the supervisor lock is not a regular file",
                ));
            }
            if stat.st_uid != uid {
                return Err(IpcError::Unauthorized(
                    "the supervisor lock is owned by another user",
                ));
            }
            // `st_mode` is `u16` on macOS and `u32` on Linux; masking in its own
            // type is portable where a widening conversion is a no-op on Linux.
            if stat.st_mode & 0o077 != 0 {
                return Err(IpcError::Unauthorized(
                    "the supervisor lock is accessible to other users",
                ));
            }
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => Ok(Self {
                    _file: file,
                    socket: socket.to_owned(),
                }),
                Err(rustix::io::Errno::WOULDBLOCK) => Err(IpcError::Busy),
                Err(_) => Err(IpcError::LockFailed(
                    "the supervisor lock could not be taken",
                )),
            }
        }
    }

    /// A bound supervisor socket. Dropping it removes the socket file, if
    /// the path still names the socket this process created.
    #[derive(Debug)]
    pub struct SupervisorIpc {
        listener: UnixListener,
        path: PathBuf,
        identity: (u64, u64),
        expected_uid: u32,
        /// Where a `disconnect` request is delivered; without one the
        /// request is refused `IPC_BAD_REQUEST`.
        disconnect: Option<mpsc::Sender<()>>,
    }

    impl SupervisorIpc {
        /// Deliver `disconnect` requests to `sender` (M0-03). The channel is
        /// bounded by its sender; a request arriving while an earlier one is
        /// still undelivered is answered but not queued twice.
        #[must_use]
        pub fn with_disconnect(mut self, sender: mpsc::Sender<()>) -> Self {
            self.disconnect = Some(sender);
            self
        }

        /// Bind the profile's supervisor socket. Only the holder of the
        /// profile lock may probe, unlink and bind, so the lock is required.
        pub fn bind(path: &Path, lock: &ProfileLock) -> Result<Self, IpcError> {
            Self::bind_for_uid(path, effective_uid(), lock)
        }

        /// Bind, authorizing peers whose UID is `expected_uid`. Only tests
        /// pass anything but [`effective_uid`], to exercise the refusal.
        #[doc(hidden)]
        pub fn bind_for_uid(
            path: &Path,
            expected_uid: u32,
            lock: &ProfileLock,
        ) -> Result<Self, IpcError> {
            if lock.socket != path {
                return Err(IpcError::Io("the profile lock is for another socket"));
            }
            check_path_length(path)?;
            let own_uid = effective_uid();
            check_directory(path, own_uid)?;
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    if !metadata.file_type().is_socket() {
                        return Err(IpcError::Io(
                            "the supervisor socket path exists and is not a socket",
                        ));
                    }
                    // Under the lock no other supervisor of this version can
                    // be binding. A live listener is one from before the lock
                    // existed; refused is a stale file left by a killed one.
                    match std::os::unix::net::UnixStream::connect(path) {
                        Ok(_) => return Err(IpcError::Busy),
                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                            std::fs::remove_file(path).map_err(|_| {
                                IpcError::Io("a stale supervisor socket could not be removed")
                            })?;
                        }
                        Err(_) => {
                            return Err(IpcError::Io(
                                "an existing supervisor socket could not be probed",
                            ));
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(IpcError::Io("the supervisor socket path is unreadable")),
            }
            let listener = UnixListener::bind(path).map_err(|error| match error.kind() {
                io::ErrorKind::AddrInUse => IpcError::Busy,
                _ => IpcError::Io("the supervisor socket could not be bound"),
            })?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| IpcError::Io("the supervisor socket mode could not be set"))?;
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| IpcError::Io("the bound supervisor socket vanished"))?;
            Ok(Self {
                listener,
                path: path.to_owned(),
                identity: (metadata.dev(), metadata.ino()),
                expected_uid,
                disconnect: None,
            })
        }

        /// Serve status requests until `cancel` fires. One connection at a
        /// time, each bounded by [`IPC_IO_TIMEOUT`], so the server's memory
        /// and time are bounded whatever a local peer does.
        pub async fn serve(
            self,
            status: watch::Receiver<SupervisorStatus>,
            cancel: CancellationToken,
        ) {
            let mut counters = IpcCounters::default();
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = self.listener.accept() => accepted,
                };
                let Ok((stream, _)) = accepted else {
                    // A transient accept failure (EMFILE, say) must not spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                // A peer whose credentials cannot be read -- a same-user
                // probe that already closed, as a second `connect` checking
                // the lock does -- is not a refused user; it is counted with
                // the malformed requests, so `peers_refused` counts only
                // peers the kernel reported as another UID.
                match stream.peer_cred() {
                    Ok(credential) if peer_is_authorized(credential.uid(), self.expected_uid) => {}
                    Ok(_) => {
                        counters.peers_refused = counters.peers_refused.saturating_add(1);
                        refuse_unanswered(stream).await;
                        continue;
                    }
                    Err(_) => {
                        counters.bad_requests = counters.bad_requests.saturating_add(1);
                        drop(stream);
                        continue;
                    }
                }
                match tokio::time::timeout(
                    IPC_IO_TIMEOUT,
                    answer(stream, &status, self.disconnect.as_ref(), &mut counters),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(())) | Err(_) => {
                        counters.bad_requests = counters.bad_requests.saturating_add(1);
                    }
                }
            }
        }
    }

    impl Drop for SupervisorIpc {
        fn drop(&mut self) {
            if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
                && (metadata.dev(), metadata.ino()) == self.identity
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    /// A reset or broken pipe from an authorized supervisor is the same
    /// refusal as a clean close without an answer: the supervisor dropped
    /// this reader. The server closes refused peers cleanly
    /// ([`refuse_unanswered`]); this keeps the answer right if a reset
    /// arrives anyway.
    fn closed_unanswered(error: &io::Error) -> Option<IpcError> {
        matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
        )
        .then_some(IpcError::Unauthorized(CLOSED_UNANSWERED))
    }

    /// Close a refused peer's connection without answering, so that it reads
    /// a clean end of stream. Dropping the socket while the peer's request is
    /// still unread makes Linux send a reset, which the peer would see as an
    /// I/O error rather than as this refusal (macOS closes cleanly either
    /// way; M6-C132, hosted run 36209560738). So: shut down the write half
    /// first -- the peer's read ends now -- then read and discard at most one
    /// request line, bounded by [`IPC_IO_TIMEOUT`], before dropping. Nothing
    /// read is interpreted.
    async fn refuse_unanswered(mut stream: UnixStream) {
        let _ = stream.shutdown().await;
        let mut discard = [0_u8; MAX_REQUEST_BYTES + 1];
        let drain = async {
            let mut total = 0_usize;
            while total <= MAX_REQUEST_BYTES {
                match stream.read(&mut discard).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => total += read,
                }
            }
        };
        let _ = tokio::time::timeout(IPC_IO_TIMEOUT, drain).await;
    }

    async fn answer(
        mut stream: UnixStream,
        status: &watch::Receiver<SupervisorStatus>,
        disconnect: Option<&mpsc::Sender<()>>,
        counters: &mut IpcCounters,
    ) -> Result<(), ()> {
        let mut request = Vec::with_capacity(MAX_REQUEST_BYTES);
        let mut byte = [0_u8; 1];
        loop {
            match stream.read(&mut byte).await {
                Ok(0) => break,
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) if request.len() < MAX_REQUEST_BYTES => request.push(byte[0]),
                Ok(_) | Err(_) => return Err(()),
            }
        }
        let snapshot = |counters: &IpcCounters| {
            let mut snapshot = status.borrow().clone();
            snapshot.ipc = *counters;
            IpcResponse {
                schema_version: IPC_SCHEMA_VERSION,
                ok: true,
                result: Some(snapshot),
                error: None,
            }
        };
        let response = if request == STATUS_REQUEST.as_bytes() {
            counters.requests_served = counters.requests_served.saturating_add(1);
            snapshot(counters)
        } else if let (true, Some(disconnect)) =
            (request == DISCONNECT_REQUEST.as_bytes(), disconnect)
        {
            // Full means an earlier request is still undelivered: this one
            // is the same request, so it is answered and not queued twice.
            // Closed means the supervisor is already past its stop loop.
            let _ = disconnect.try_send(());
            counters.disconnects_requested = counters.disconnects_requested.saturating_add(1);
            snapshot(counters)
        } else {
            counters.bad_requests = counters.bad_requests.saturating_add(1);
            IpcResponse {
                schema_version: IPC_SCHEMA_VERSION,
                ok: false,
                result: None,
                error: Some("IPC_BAD_REQUEST".to_owned()),
            }
        };
        let mut line = serde_json::to_vec(&response).map_err(|_| ())?;
        line.push(b'\n');
        stream.write_all(&line).await.map_err(|_| ())?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Read the supervisor's status for the socket at `path`.
    pub async fn query_status(path: &Path) -> Result<SupervisorStatus, IpcError> {
        query_status_for_uid(path, effective_uid()).await
    }

    /// Ask the supervisor at `path` to stop (M0-03), returning its snapshot
    /// as it stood when the request was accepted. The reader's checks are
    /// exactly `status`'s: the socket file, then the listening peer's UID.
    pub async fn request_disconnect(path: &Path) -> Result<SupervisorStatus, IpcError> {
        exchange(path, effective_uid(), DISCONNECT_REQUEST).await
    }

    /// Read the status, authorizing a listening peer whose UID is
    /// `expected_peer_uid`. The socket file is always checked against this
    /// process's own UID; only tests pass anything but [`effective_uid`]
    /// here, to exercise the peer check on its own -- a file check against
    /// the shifted UID would refuse first and leave the peer check untested
    /// (measured: the first version of that test stayed green with the peer
    /// check deleted).
    #[doc(hidden)]
    pub async fn query_status_for_uid(
        path: &Path,
        expected_peer_uid: u32,
    ) -> Result<SupervisorStatus, IpcError> {
        exchange(path, expected_peer_uid, STATUS_REQUEST).await
    }

    /// One bounded request/answer exchange with the supervisor socket.
    async fn exchange(
        path: &Path,
        expected_peer_uid: u32,
        request: &'static str,
    ) -> Result<SupervisorStatus, IpcError> {
        check_path_length(path)?;
        check_socket_file(path, effective_uid())?;
        let mut stream = match tokio::time::timeout(IPC_IO_TIMEOUT, UnixStream::connect(path)).await
        {
            Err(_) => return Err(IpcError::Timeout),
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                return Err(match error.kind() {
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound => IpcError::Absent,
                    io::ErrorKind::PermissionDenied => {
                        IpcError::Unauthorized("the supervisor socket refused this user")
                    }
                    _ => IpcError::Io("could not connect to the supervisor socket"),
                });
            }
        };
        let peer = stream
            .peer_cred()
            .map_err(|_| IpcError::Io("the supervisor's credentials could not be read"))?;
        if !peer_is_authorized(peer.uid(), expected_peer_uid) {
            return Err(IpcError::Unauthorized(
                "the process listening on the supervisor socket is another user",
            ));
        }
        let exchange = async {
            stream
                .write_all(format!("{request}\n").as_bytes())
                .await
                .map_err(|error| {
                    closed_unanswered(&error)
                        .unwrap_or(IpcError::Io("could not send the supervisor request"))
                })?;
            let mut response = Vec::new();
            let mut limited = (&mut stream).take(MAX_RESPONSE_BYTES as u64 + 1);
            limited.read_to_end(&mut response).await.map_err(|error| {
                closed_unanswered(&error)
                    .unwrap_or(IpcError::Io("could not read the status answer"))
            })?;
            if response.len() > MAX_RESPONSE_BYTES {
                return Err(IpcError::Malformed);
            }
            Ok(response)
        };
        let response = tokio::time::timeout(IPC_IO_TIMEOUT, exchange)
            .await
            .map_err(|_| IpcError::Timeout)??;
        // An authorized peer closing without an answer is a supervisor that
        // refused this reader (another UID from its point of view).
        if response.is_empty() {
            return Err(IpcError::Unauthorized(CLOSED_UNANSWERED));
        }
        let response: IpcResponse =
            serde_json::from_slice(&response).map_err(|_| IpcError::Malformed)?;
        match (response.schema_version, response.ok, response.result) {
            (IPC_SCHEMA_VERSION, true, Some(status)) => Ok(status),
            _ => Err(IpcError::Malformed),
        }
    }
}

#[cfg(unix)]
pub use unix::{
    ProfileLock, SupervisorIpc, effective_uid, lock_path, query_status, query_status_for_uid,
    request_disconnect,
};

/// Read the supervisor's status; this platform has no supervisor IPC.
#[cfg(not(unix))]
pub async fn query_status(_path: &Path) -> Result<SupervisorStatus, IpcError> {
    Err(IpcError::Unsupported)
}

/// Ask the supervisor to stop; this platform has no supervisor IPC.
#[cfg(not(unix))]
pub async fn request_disconnect(_path: &Path) -> Result<SupervisorStatus, IpcError> {
    Err(IpcError::Unsupported)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        dir
    }

    /// Take the profile lock and bind, as `connect` does.
    fn bind(path: &std::path::Path) -> Result<(ProfileLock, SupervisorIpc), IpcError> {
        let lock = ProfileLock::acquire(path)?;
        let ipc = SupervisorIpc::bind(path, &lock)?;
        Ok((lock, ipc))
    }

    fn snapshot() -> SupervisorStatus {
        SupervisorStatus {
            pid: 7,
            state: "ready".to_owned(),
            device_id: "device-a".to_owned(),
            ..SupervisorStatus::default()
        }
    }

    /// The slow-start counters are additive: absent when the setting is off
    /// and from an older supervisor, and unknown to an older reader.
    #[test]
    fn tcp_start_counts_are_absent_unless_configured() {
        let off = serde_json::to_string(&snapshot()).expect("status");
        assert!(!off.contains("tcp_start"), "{off}");
        let read: SupervisorStatus = serde_json::from_str(&off).expect("older snapshot");
        assert_eq!(read.tcp_start, None);
        let counts = crate::TcpStartCounts {
            active: 2,
            reno: 3,
            ..Default::default()
        };
        let on = SupervisorStatus {
            tcp_start: Some(counts),
            ..snapshot()
        };
        let text = serde_json::to_string(&on).expect("status");
        let read: SupervisorStatus = serde_json::from_str(&text).expect("snapshot");
        assert_eq!(read.tcp_start, Some(counts));
    }

    #[tokio::test]
    async fn a_same_user_reader_gets_the_snapshot_and_the_socket_is_owner_only() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let (_lock, ipc) = bind(&path).expect("bind");
        let mode = std::fs::metadata(&path)
            .expect("socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the socket must be owner-only");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let status = query_status(&path).await.expect("status");
        assert_eq!(status.state, "ready");
        assert_eq!(status.ipc.requests_served, 1);
        cancel.cancel();
        server.await.expect("server joins");
        assert!(
            !path.exists(),
            "the socket file is removed when the server ends"
        );
    }

    /// M0-03: `disconnect` delivers one stop request and is answered with
    /// the snapshot; a second request while the first is undelivered is
    /// answered but not queued twice, so the bounded channel never grows.
    #[tokio::test]
    async fn a_disconnect_request_is_delivered_once_and_answered() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let (_lock, ipc) = bind(&path).expect("bind");
        let (stop_tx, mut stop_rx) = tokio::sync::mpsc::channel(1);
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.with_disconnect(stop_tx).serve(rx, cancel.clone()));
        let first = request_disconnect(&path).await.expect("disconnect");
        assert_eq!(first.pid, 7);
        assert_eq!(first.ipc.disconnects_requested, 1);
        let second = request_disconnect(&path).await.expect("disconnect again");
        assert_eq!(second.ipc.disconnects_requested, 2);
        assert_eq!(stop_rx.try_recv(), Ok(()), "the request must be delivered");
        assert!(
            stop_rx.try_recv().is_err(),
            "an undelivered duplicate must not be queued"
        );
        // `status` is not a stop request.
        let status = query_status(&path).await.expect("status");
        assert_eq!(status.ipc.requests_served, 1);
        assert!(stop_rx.try_recv().is_err());
        cancel.cancel();
        server.await.expect("server joins");
    }

    /// M0-03 review: a peer the kernel reports as another UID is closed
    /// unanswered **before** its request is read, so its `disconnect` never
    /// reaches the stop channel.
    #[tokio::test]
    async fn another_uids_disconnect_never_delivers_a_stop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let other = effective_uid().wrapping_add(1);
        let lock = ProfileLock::acquire(&path).expect("lock");
        let ipc = SupervisorIpc::bind_for_uid(&path, other, &lock).expect("bind");
        let (stop_tx, mut stop_rx) = tokio::sync::mpsc::channel(1);
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.with_disconnect(stop_tx).serve(rx, cancel.clone()));
        let mut stream = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect");
        stream
            .write_all(format!("{DISCONNECT_REQUEST}\n").as_bytes())
            .await
            .expect("request written");
        let mut answer = Vec::new();
        let read = tokio::time::timeout(IPC_IO_TIMEOUT, stream.read_to_end(&mut answer))
            .await
            .expect("answer within the IPC timeout");
        assert!(
            read.is_ok(),
            "a refused peer must see a clean close: {read:?}"
        );
        assert!(answer.is_empty(), "a refused peer is not answered");
        drop(stream);
        cancel.cancel();
        server.await.expect("server joins");
        assert!(
            stop_rx.try_recv().is_err(),
            "another UID's disconnect must never deliver a stop"
        );
    }

    /// A server with nowhere to deliver `disconnect` refuses it rather than
    /// answering as though it would stop.
    #[tokio::test]
    async fn a_disconnect_with_nowhere_to_go_is_refused() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let (_lock, ipc) = bind(&path).expect("bind");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let error = request_disconnect(&path).await.expect_err("refused");
        assert_eq!(error, IpcError::Malformed);
        cancel.cancel();
        server.await.expect("server joins");
    }

    #[tokio::test]
    async fn a_peer_with_another_uid_is_closed_unanswered() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        // The server authorizes a UID that is not this process's, so this
        // process is, to it, another user: the real peer_cred path refuses.
        let other = effective_uid().wrapping_add(1);
        let lock = ProfileLock::acquire(&path).expect("lock");
        let ipc = SupervisorIpc::bind_for_uid(&path, other, &lock).expect("bind");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let error = query_status(&path).await.expect_err("refused");
        assert_eq!(error.code(), "IPC_UNAUTHORIZED", "{error}");
        cancel.cancel();
        server.await.expect("server joins");
    }

    /// M6-C132, hosted run 36209560738: the server itself must close a
    /// refused peer cleanly. A raw reader that has sent its request reads an
    /// empty answer and a clean end of stream -- not a reset, which Linux
    /// sends when a socket is dropped with the request still unread -- so the
    /// refusal does not depend on the client mapping a reset.
    #[tokio::test]
    async fn a_refused_peer_reads_a_clean_end_of_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let other = effective_uid().wrapping_add(1);
        let lock = ProfileLock::acquire(&path).expect("lock");
        let ipc = SupervisorIpc::bind_for_uid(&path, other, &lock).expect("bind");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let mut stream = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect");
        stream
            .write_all(format!("{STATUS_REQUEST}\n").as_bytes())
            .await
            .expect("request written");
        let mut answer = Vec::new();
        let read = tokio::time::timeout(IPC_IO_TIMEOUT, stream.read_to_end(&mut answer))
            .await
            .expect("answer within the IPC timeout");
        assert!(
            read.is_ok(),
            "a refused peer must see a clean close: {read:?}"
        );
        assert!(answer.is_empty(), "a refused peer is not answered");
        // Closing ends the server's bounded drain of this connection.
        drop(stream);
        cancel.cancel();
        server.await.expect("server joins");
    }

    #[tokio::test]
    async fn a_reader_refuses_a_supervisor_running_as_another_uid() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let (_lock, ipc) = bind(&path).expect("bind");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let other = effective_uid().wrapping_add(1);
        let error = query_status_for_uid(&path, other)
            .await
            .expect_err("refused");
        assert_eq!(
            error,
            IpcError::Unauthorized(
                "the process listening on the supervisor socket is another user"
            )
        );
        cancel.cancel();
        server.await.expect("server joins");
    }

    #[tokio::test]
    async fn a_socket_readable_by_others_is_refused_before_connecting() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let (_lock, ipc) = bind(&path).expect("bind");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let error = query_status(&path).await.expect_err("refused");
        assert_eq!(
            error,
            IpcError::Unauthorized("the supervisor socket is accessible to other users")
        );
        cancel.cancel();
        server.await.expect("server joins");
    }

    #[tokio::test]
    async fn a_group_writable_directory_is_refused_for_the_socket() {
        let dir = private_dir();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770))
            .expect("chmod");
        let error = bind(&dir.path().join("s.sock")).expect_err("refused");
        assert!(matches!(error, IpcError::Unauthorized(_)), "{error:?}");
    }

    #[tokio::test]
    async fn a_live_supervisor_holds_the_profile_and_a_stale_socket_is_replaced() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let first = bind(&path).expect("bind");
        assert_eq!(bind(&path).expect_err("busy"), IpcError::Busy);
        // A killed supervisor leaves its socket file behind, nobody
        // listening; its lock went with its process.
        let stale = std::os::unix::net::UnixListener::bind(dir.path().join("t.sock"))
            .expect("stale listener");
        drop(stale);
        let replaced = bind(&dir.path().join("t.sock")).expect("stale replaced");
        drop(replaced);
        drop(first);
        assert!(!path.exists());
    }

    /// The M6-06 review's race: two supervisors starting together must not
    /// both win. The lock is a non-blocking `flock` on an open file
    /// description, so two acquisitions in one process conflict exactly as
    /// two processes do; the process-level race is
    /// `ops_gate_cli::two_connects_started_together_leave_exactly_one_supervisor`.
    #[test]
    fn concurrent_lock_attempts_admit_exactly_one() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        for _ in 0..50 {
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            // Spawn all eight before joining any: the barrier needs them all.
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    let (barrier, path) = (barrier.clone(), path.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        ProfileLock::acquire(&path)
                    })
                })
                .collect();
            let results: Vec<_> = threads
                .into_iter()
                .map(|thread| thread.join().expect("join"))
                .collect();
            let won = results.iter().filter(|result| result.is_ok()).count();
            let busy = results
                .iter()
                .filter(|result| matches!(result, Err(IpcError::Busy)))
                .count();
            assert_eq!((won, busy), (1, 7), "{results:?}");
        }
    }

    #[test]
    fn a_lock_that_is_a_symlink_or_open_to_others_is_refused() {
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, b"").expect("target");
        std::os::unix::fs::symlink(&target, lock_path(&path)).expect("symlink");
        assert_eq!(
            ProfileLock::acquire(&path).expect_err("symlink"),
            IpcError::Unauthorized("the supervisor lock is a symbolic link")
        );
        std::fs::remove_file(lock_path(&path)).expect("unlink");
        std::fs::write(lock_path(&path), b"").expect("lock file");
        std::fs::set_permissions(lock_path(&path), std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert_eq!(
            ProfileLock::acquire(&path).expect_err("mode"),
            IpcError::Unauthorized("the supervisor lock is accessible to other users")
        );
    }

    #[tokio::test]
    async fn a_live_listener_without_the_lock_is_still_busy() {
        // A supervisor from before the lock: listening, holding no lock.
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let _old = std::os::unix::net::UnixListener::bind(&path).expect("old supervisor");
        assert_eq!(bind(&path).expect_err("busy"), IpcError::Busy);
    }

    #[tokio::test]
    async fn no_socket_is_absent_and_a_long_path_is_refused() {
        let dir = private_dir();
        assert_eq!(
            query_status(&dir.path().join("none.sock"))
                .await
                .expect_err("absent"),
            IpcError::Absent
        );
        let long = dir.path().join("x".repeat(MAX_SOCKET_PATH_BYTES));
        assert_eq!(bind(&long).expect_err("long"), IpcError::PathTooLong);
    }

    #[tokio::test]
    async fn an_unknown_request_is_answered_bad_request_and_counted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = private_dir();
        let path = dir.path().join("s.sock");
        let (_lock, ipc) = bind(&path).expect("bind");
        let (_tx, rx) = watch::channel(snapshot());
        let cancel = CancellationToken::new();
        let server = tokio::spawn(ipc.serve(rx, cancel.clone()));
        let mut stream = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect");
        stream.write_all(b"disconnect\n").await.expect("write");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.expect("read");
        assert!(answer.contains("IPC_BAD_REQUEST"), "{answer}");
        let status = query_status(&path).await.expect("status");
        assert_eq!(status.ipc.bad_requests, 1);
        assert_eq!(status.ipc.requests_served, 1);
        cancel.cancel();
        server.await.expect("server joins");
    }
}

/// M7-C168: the per-code OPEN refusal counts in the `status` snapshot.
#[cfg(test)]
mod m7c168_tests {
    use super::*;
    use tunnel_protocol::open_refusal;

    fn counted() -> crate::ConnectionStatus {
        let mut status = crate::ConnectionStatus {
            phase: "active".to_owned(),
            ..crate::ConnectionStatus::default()
        };
        status
            .open_refusals_sent
            .record(open_refusal::CONNECTOR_DRAINING);
        status
            .open_refusals_sent
            .record(open_refusal::CONNECTOR_DRAINING);
        status
            .open_refusals_sent
            .record(open_refusal::STREAM_FORGOTTEN);
        status
    }

    fn response_line(session: SessionStatus) -> String {
        serde_json::to_string(&IpcResponse {
            schema_version: IPC_SCHEMA_VERSION,
            ok: true,
            result: Some(SupervisorStatus {
                pid: 7,
                state: "ready".to_owned(),
                session: Some(session),
                ..SupervisorStatus::default()
            }),
            error: None,
        })
        .expect("serialize")
    }

    /// Red before the fix: the session object had no `open_refusals_sent`.
    #[test]
    fn m7c168_status_session_carries_every_fixed_refusal_code_and_round_trips() {
        let line = response_line(SessionStatus::from(&counted()));
        let value: serde_json::Value = serde_json::from_str(&line).expect("json");
        let refusals = value["result"]["session"]["open_refusals_sent"]
            .as_object()
            .unwrap_or_else(|| panic!("no open_refusals_sent object in {line}"));
        let keys: Vec<&str> = refusals.keys().map(String::as_str).collect();
        let mut expected: Vec<&str> = open_refusal::CODES.to_vec();
        expected.sort_unstable();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, expected, "exactly the fixed codes, zeros included");
        for code in open_refusal::CODES {
            let want = match code {
                "GOAWAY" => 2,
                "STREAM_EXISTS" => 1,
                _ => 0,
            };
            assert_eq!(refusals[code].as_u64(), Some(want), "{code}");
        }
        // Counters only: no reason text or category reaches the snapshot.
        for refusal in open_refusal::ALL {
            assert!(!line.contains(refusal.reason()), "reason in {line}");
            assert!(
                !line.contains(&format!("\"{}\"", refusal.category())),
                "category in {line}"
            );
        }
        // The reader the `status` command uses parses it back unchanged.
        let parsed: IpcResponse = serde_json::from_str(&line).expect("parse");
        assert_eq!(
            serde_json::to_value(&parsed).expect("value"),
            value,
            "round trip"
        );
    }

    /// Additive: a supervisor from before M7-C168 omits the field and a newer
    /// one may add a code; the reader keeps schema version 1 and accepts both.
    #[test]
    fn m7c168_status_reader_accepts_an_older_or_newer_session_object() {
        let line = response_line(SessionStatus::from(&counted()));
        let mut value: serde_json::Value = serde_json::from_str(&line).expect("json");
        let session = value["result"]["session"]
            .as_object_mut()
            .expect("session object");
        assert_eq!(
            session.remove("recoveries_completed"),
            Some(serde_json::json!(0))
        );
        session.remove("open_refusals_sent");
        assert!(session.remove("candidate_warm").is_some());
        assert!(session.remove("control_queue").is_some());
        assert!(session.remove("http_body_zstd").is_some());
        let older: IpcResponse = serde_json::from_value(value.clone()).expect("older parses");
        let older = serde_json::to_value(&older).expect("value");
        assert!(
            older["result"]["session"]
                .get("recoveries_completed")
                .is_none()
        );
        assert!(older["result"]["session"].get("candidate_warm").is_none());
        assert!(older["result"]["session"].get("control_queue").is_none());
        assert!(older["result"]["session"].get("http_body_zstd").is_none());
        // Absent stays absent: an older supervisor's silence must not be
        // re-printed as eight zeros, which would read as "no refusals".
        assert!(
            older["result"]["session"]
                .get("open_refusals_sent")
                .is_none(),
            "an absent field was re-serialized: {older}"
        );
        value["result"]["session"]["open_refusals_sent"] =
            serde_json::json!({"GOAWAY": 4, "SOME_FUTURE_CODE": 9});
        let newer: IpcResponse = serde_json::from_value(value).expect("newer parses");
        let newer = serde_json::to_value(&newer).expect("value");
        let refusals = &newer["result"]["session"]["open_refusals_sent"];
        assert_eq!(refusals["GOAWAY"].as_u64(), Some(4));
        assert!(refusals.get("SOME_FUTURE_CODE").is_none(), "{refusals}");
    }
}

#[cfg(test)]
mod stream_cursor_status_tests;
