//! Private, opt-in C11 capture hooks used by the diagnostics adapter.
//!
//! Ordinary acceptance commands do not write these files. A C11 child receives a
//! private capture directory through C11_INNER_CAPTURE_DIR; the hooks then
//! persist only bounded, joined process streams, payload-free snapshots, and
//! the exact values which the fixture actually used. The parent adapter reads
//! the files before the temporary directory is removed and never includes raw
//! values in a receipt or error.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::OnceLock,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::mpsc::{SyncSender, sync_channel},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::{HarnessError, Result};

const MANIFEST_FILE: &str = "sentinels.bin";
/// Marks a manifest record as retiring a previously recorded value.
pub(crate) const RETIRED_SENTINEL_FLAG: u8 = 0x80;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;

static STREAM_SEQUENCE: AtomicU64 = AtomicU64::new(1);
type RecordedSentinel = (PathBuf, u8, Vec<u8>);
/// Upper bound on UDP private endpoints one C11 child may hold a TCP twin for.
const MAX_UDP_ENDPOINT_TWINS: usize = 256;
type TcpTwins = BTreeMap<SocketAddr, TcpListener>;

/// Everything a C11 child's capture mutates: the sentinels already written to
/// the manifest, the held TCP twins, and (implicitly) the capture files.
#[derive(Default)]
struct CaptureState {
    recorded: BTreeSet<RecordedSentinel>,
    twins: TcpTwins,
}

type CaptureJob = Box<dyn FnOnce(&mut CaptureState) + Send>;

/// Jobs queued behind the capture owner. A full queue makes the recording
/// caller wait its turn; a capture record is never dropped or reordered.
const CAPTURE_QUEUE: usize = 64;

/// The one thread that owns [`CaptureState`] and performs every capture write
/// in arrival order. It exists only in a C11 child: every entry point returns
/// before reaching it when `C11_INNER_CAPTURE_DIR` is unset. The hooks are
/// called from synchronous code, so the owner is an operating-system thread
/// and a caller waits for its own job's result, exactly as long as the file
/// write it asked for takes.
static CAPTURE_OWNER: OnceLock<SyncSender<CaptureJob>> = OnceLock::new();

fn capture_owner() -> &'static SyncSender<CaptureJob> {
    CAPTURE_OWNER.get_or_init(|| {
        let (jobs, inbox) = sync_channel::<CaptureJob>(CAPTURE_QUEUE);
        // If the thread cannot start, `inbox` is dropped with the closure and
        // every later job reports that the owner stopped.
        let _ = std::thread::Builder::new()
            .name("c11-capture".into())
            .spawn(move || {
                let mut state = CaptureState::default();
                for job in inbox {
                    job(&mut state);
                }
            });
        jobs
    })
}

/// Return the opt-in capture directory, if the current process is a C11
/// child. Ordinary acceptance runs do not pay any I/O cost at all.
pub(crate) fn capture_dir() -> Option<PathBuf> {
    std::env::var_os("C11_INNER_CAPTURE_DIR").map(PathBuf::from)
}

/// Record one exact value which the fixture really used. The category name is
/// stable and never caller data; values are bounded and written with a binary
/// length prefix so arbitrary token/payload bytes remain unambiguous.
/// Retire a previously recorded sentinel.
///
/// A `private_endpoint` sentinel names a socket address, and once that socket
/// closes the operating system is free to hand the same port to anything else
/// in the same run, including a managed child's own ephemeral client socket.
/// The scanner compares exact bytes, so a recycled port would be reported as a
/// leak of an endpoint that no longer exists. Retiring the value when its
/// socket closes removes that false positive.
///
/// **What it costs, stated exactly.** Both readers (the C11 adapter and
/// `scripts/m0-payload-scan.py`) apply the tombstones to the manifest before
/// scanning, and the captured streams carry no timestamps, so a retired value
/// is dropped from the *whole* scan: a disclosure of that endpoint made while
/// it was still live is not matched either.  Only endpoints still recorded at
/// the end of the run are scanned.  The M0-08 scanner reports how many values
/// were retired, so the gap is counted rather than hidden.
///
/// The manifest is append-only, so this writes a tombstone the reader applies
/// in order.
pub(crate) fn retire_sentinel(kind: &'static str, value: &[u8]) -> Result<()> {
    record_manifest_entry(kind, value, true)
}

pub(crate) fn record_sentinel(kind: &'static str, value: &[u8]) -> Result<()> {
    record_manifest_entry(kind, value, false)
}

/// Record one synthetic application request or response body (M0-09).
///
/// Only distinctive values are worth recording: the scan matches exact bytes,
/// so a short or common value ("ok", a byte fill) would match unrelated
/// diagnostics.  Callers therefore record the fixture's own distinctive
/// payloads -- a value carrying a UUID or a long generated body -- and leave
/// generic probes out.  A value over the manifest's per-record bound is
/// recorded by its leading slice, which any verbatim leak of it contains.
pub(crate) fn record_payload_sentinel(value: &[u8]) -> Result<()> {
    if value.is_empty() {
        return Ok(());
    }
    let slice = &value[..value.len().min(PAYLOAD_SENTINEL_SLICE)];
    record_sentinel("application_payload", slice)?;
    record_text_prefix(slice)
}

/// Also record the leading UTF-8 run of a binary payload (M0-08 review).
///
/// A binary value can only match a text log in an encoded form; its leading
/// valid UTF-8 run -- the `0..127` part of the M4 `i % 251` file ramp, for
/// instance -- is what a relay would print as text, JSON-escaped.  Recording
/// it gives every gate with such a payload a text domain as well.
fn record_text_prefix(value: &[u8]) -> Result<()> {
    let valid = match std::str::from_utf8(value) {
        Ok(_) => return Ok(()),
        Err(error) => error.valid_up_to(),
    };
    if valid >= TEXT_PREFIX_MIN {
        record_sentinel("application_payload", &value[..valid])?;
    }
    Ok(())
}

/// The shortest leading UTF-8 run worth recording on its own.
const TEXT_PREFIX_MIN: usize = 32;

/// The leading slice recorded for a payload larger than this.
const PAYLOAD_SENTINEL_SLICE: usize = 4096;

/// Record one application body seen on a wire funnel shared by many gates,
/// such as the 9P client's `Twrite` and `Rread` data (M0-09).
///
/// A funnel sees every body, generic ones included, so only a body that can
/// be an exact-match sentinel is recorded: at least [`WIRE_SENTINEL_MIN`]
/// bytes and not one repeated byte.  Its leading [`WIRE_SENTINEL_SLICE`]
/// bytes are recorded, which keeps the manifest bounded across a gate that
/// moves many chunks while still matching any verbatim leak of a chunk.
pub(crate) fn record_wire_payload_sentinel(value: &[u8]) -> Result<()> {
    if capture_dir().is_none() || value.len() < WIRE_SENTINEL_MIN {
        return Ok(());
    }
    if value.iter().all(|byte| *byte == value[0]) {
        return Ok(());
    }
    let slice = &value[..value.len().min(WIRE_SENTINEL_SLICE)];
    record_sentinel("application_payload", slice)?;
    record_text_prefix(slice)
}

const WIRE_SENTINEL_MIN: usize = 64;
const WIRE_SENTINEL_SLICE: usize = 256;

/// Hold, for the rest of this C11 child, the TCP port whose number equals the
/// UDP private endpoint `address`.
///
/// TCP and UDP have separate port spaces, so a live UDP endpoint on
/// `127.0.0.1:N` does not stop the operating system handing `N` to a TCP
/// socket as its ephemeral source port.  A CLI reports its own TCP source
/// addresses in `connect-status` (`control_local_addr`, `active_local_addr`,
/// `candidate_local_addr`), and those print as the same `127.0.0.1:N` text as
/// the UDP endpoint.  The scanner compares exact bytes, so that ordinary
/// allocation reads as a disclosed UDP endpoint (M7-C122).  Holding a TCP
/// listener on the same address removes `N` from the TCP ephemeral pool, so
/// no later TCP socket in the run can be given it, and the exact scan stays
/// as strict as before: a real disclosure of the UDP endpoint still matches.
///
/// Returns `Ok(false)` when a TCP socket already holds that port, so the
/// caller can allocate a different UDP port.  Outside a C11 child this does
/// nothing and returns `Ok(true)`.
pub(crate) fn hold_udp_endpoint_tcp_twin(address: SocketAddr) -> Result<bool> {
    // Relays that use TCP between them listen on the twin themselves, which
    // keeps every other socket off it just as well.
    if capture_dir().is_none() || crate::production_cluster::peers_use_tcp()? {
        return Ok(true);
    }
    hold_twin_with_owner(address)
}

/// Hold `address` in the process-wide twin set; only reached in a C11 child.
fn hold_twin_with_owner(address: SocketAddr) -> Result<bool> {
    with_capture_owner(move |state| hold_tcp_twin_in(&mut state.twins, address))
}

fn hold_tcp_twin_in(twins: &mut TcpTwins, address: SocketAddr) -> Result<bool> {
    if twins.contains_key(&address) {
        return Ok(true);
    }
    if twins.len() >= MAX_UDP_ENDPOINT_TWINS {
        return Err(HarnessError::Process(
            "C11 UDP endpoint twins exceeded their bounded limit".into(),
        ));
    }
    match TcpListener::bind(address) {
        Ok(listener) => {
            twins.insert(address, listener);
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Ok(false),
        Err(_) => Err(HarnessError::Process(
            "C11 UDP endpoint TCP twin could not be bound".into(),
        )),
    }
}

/// Record a UDP private endpoint, holding its TCP twin first.
///
/// A UDP endpoint whose port number a live TCP socket already holds cannot be
/// scanned exactly (see [`hold_udp_endpoint_tcp_twin`]), so that is a fixture
/// error rather than a sentinel which may later match an unrelated TCP
/// address.  Fixtures that allocate UDP endpoints hold the twin at allocation
/// and pick another port instead.
pub(crate) fn record_udp_endpoint_sentinel(address: SocketAddr) -> Result<()> {
    if capture_dir().is_none() {
        return Ok(());
    }
    if !hold_udp_endpoint_tcp_twin(address)? {
        return Err(HarnessError::Process(
            "C11 UDP private endpoint shares its port number with a live TCP socket".into(),
        ));
    }
    record_sentinel("private_endpoint", address.to_string().as_bytes())
}

/// Bind a loopback UDP socket whose TCP twin port is held in a C11 child.
///
/// Outside a C11 child this is exactly one ordinary `bind(127.0.0.1:0)`,
/// unless the relays use TCP between them: then the twin has to be free.  A
/// port whose twin is taken is released and another is drawn, within a fixed
/// bound.
pub(crate) fn bind_twinned_loopback_udp() -> Result<std::net::UdpSocket> {
    if crate::production_cluster::peers_use_tcp()? {
        let mut free = |address| Ok(std::net::TcpListener::bind(address).is_ok());
        return bind_twinned_loopback_udp_in(Some(&mut free));
    }
    if capture_dir().is_none() {
        return bind_twinned_loopback_udp_in(None);
    }
    bind_twinned_loopback_udp_in(Some(&mut hold_twin_with_owner))
}

/// `hold` takes the TCP twin of one drawn port; `None` twins nothing.
fn bind_twinned_loopback_udp_in(
    mut hold: Option<&mut dyn FnMut(SocketAddr) -> Result<bool>>,
) -> Result<std::net::UdpSocket> {
    const MAX_ATTEMPTS: usize = 64;
    for _ in 0..MAX_ATTEMPTS {
        let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let Some(hold) = hold.as_mut() else {
            return Ok(socket);
        };
        if hold(socket.local_addr()?)? {
            return Ok(socket);
        }
    }
    Err(HarnessError::Process(
        "C11 could not allocate a UDP port whose TCP twin was free".into(),
    ))
}

fn record_manifest_entry(kind: &'static str, value: &[u8], retired: bool) -> Result<()> {
    let Some(directory) = capture_dir() else {
        return Ok(());
    };
    let kind_code = match kind {
        "credential" => 1_u8,
        "application_payload" => 2,
        "filesystem_path" => 3,
        "private_endpoint" => 4,
        _ => {
            return Err(HarnessError::Process(
                "C11 sentinel category is not supported".into(),
            ));
        }
    };
    if value.is_empty() || value.len() > MAX_RECORD_BYTES {
        return Err(HarnessError::Process(
            "C11 sentinel value exceeded its bounded capture limit".into(),
        ));
    }
    let kind_code = if retired {
        kind_code | RETIRED_SENTINEL_FLAG
    } else {
        kind_code
    };
    let key = (directory.clone(), kind_code, value.to_vec());
    let newly_recorded = with_capture_owner(move |state| {
        if state.recorded.contains(&key) {
            return Ok(false);
        }
        let value = &key.2;
        let path = directory.join(MANIFEST_FILE);
        let existing = existing_regular_file_len(&path, "C11 sentinel manifest")?;
        let record_bytes = 1_u64
            .saturating_add(4)
            .saturating_add(u64::try_from(value.len()).unwrap_or(u64::MAX));
        if existing.saturating_add(record_bytes) > MAX_MANIFEST_BYTES {
            return Err(HarnessError::Process(
                "C11 sentinel manifest exceeded its bounded capture limit".into(),
            ));
        }
        let mut file = open_private_append(&path, "C11 sentinel manifest")?;
        let length = u32::try_from(value.len()).map_err(|_| {
            HarnessError::Process("C11 sentinel length exceeded its bounded limit".into())
        })?;
        file.write_all(&[kind_code])
            .and_then(|_| file.write_all(&length.to_le_bytes()))
            .and_then(|_| file.write_all(value))
            .map_err(|_| HarnessError::Process("C11 sentinel manifest write failed".into()))?;
        state.recorded.insert(key);
        Ok(true)
    })?;
    // Emitted on the recording caller's thread, after the manifest holds the
    // value, so the event reaches whichever subscriber that caller runs under.
    if newly_recorded && !retired {
        plant_witness_leak(kind, value);
    }
    Ok(())
}

/// Names the one sentinel kind the M0-08 witness control plants.
const WITNESS_PLANT_ENV: &str = "M0_PAYLOAD_SCAN_PLANT";
/// The tracing target of the planted event.  `scripts/m0-payload-scan.py`
/// attributes a witness hit to the plant only when it lies on a line carrying
/// this target, so a genuine leak is never credited to the control.
const WITNESS_PLANT_TARGET: &str = "tunnel_relay::m0_payload_scan_witness";
static WITNESS_PLANTED: AtomicBool = AtomicBool::new(false);

/// The M0-08 declared-witness control: deliberately leak one recorded value.
///
/// Only a capture child whose parent set `M0_PAYLOAD_SCAN_PLANT` to a
/// sentinel kind does anything here.  The first recorded value of that kind
/// is emitted once, as a `DEBUG` event under the target
/// `tunnel_relay::m0_payload_scan_witness`, with the value formatted by
/// `Debug` (`planted = ?value`, the decimal byte list a careless
/// `debug!(?body)` in the relay would print).  So the control proves three
/// things at once: a `tunnel_relay` target at `debug` reaches the scanned
/// stream, the scanner matches a `Debug`-formatted byte slice inside JSON
/// tracing output, and it does so for binary payloads as well as text.
/// Ordinary acceptance runs never set the variable, and the scanner removes
/// it from every clean run's environment.
fn plant_witness_leak(kind: &'static str, value: &[u8]) {
    if std::env::var(WITNESS_PLANT_ENV).ok().as_deref() != Some(kind) {
        return;
    }
    if WITNESS_PLANTED.swap(true, Ordering::SeqCst) {
        return;
    }
    tracing::debug!(
        target: WITNESS_PLANT_TARGET,
        kind,
        planted = ?value,
        "M0-08 witness control: planted a recorded sentinel"
    );
}

/// Persist both joined output streams from one ManagedProcess. Each process
/// gets a distinct prefix, so the parent can expose explicit inner roles
/// without guessing how many clients a scenario launched.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_process_streams(
    pid: Option<u32>,
    name: &str,
    stdout: &[u8],
    stderr: &[u8],
    stdout_overflow: bool,
    stderr_overflow: bool,
    stdout_read_error: bool,
    stderr_read_error: bool,
) -> Result<()> {
    let Some(directory) = capture_dir() else {
        return Ok(());
    };
    if stdout_overflow || stderr_overflow {
        return Err(HarnessError::Process(
            "C11 managed-process capture overflowed its bounded stream".into(),
        ));
    }
    if stdout_read_error || stderr_read_error {
        return Err(HarnessError::Process(
            "C11 managed-process capture read failed".into(),
        ));
    }
    if stdout.len() > MAX_SNAPSHOT_BYTES || stderr.len() > MAX_SNAPSHOT_BYTES {
        return Err(HarnessError::Process(
            "C11 managed-process capture exceeded its bounded limit".into(),
        ));
    }
    let safe_name = safe_component(name);
    let sequence = STREAM_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let prefix = format!("managed-{}-{sequence}-{safe_name}", pid.unwrap_or(0));
    let (stdout, stderr) = (stdout.to_vec(), stderr.to_vec());
    with_capture_owner(move |_| {
        write_new(&directory.join(format!("{prefix}.stdout")), &stdout)?;
        write_new(&directory.join(format!("{prefix}.stderr")), &stderr)
    })
}

/// Append a payload-free snapshot emitted by a relay or proxy. The caller
/// supplies fields from an existing typed diagnostic object; this function
/// performs no formatting or redaction and therefore cannot manufacture
/// evidence by itself.
pub(crate) fn record_snapshot(role: &str, bytes: &[u8]) -> Result<()> {
    let Some(directory) = capture_dir() else {
        return Ok(());
    };
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(HarnessError::Process(
            "C11 payload-free snapshot exceeded its bounded limit".into(),
        ));
    }
    let path = directory.join(format!("snapshot-{}.bin", safe_component(role)));
    let bytes = bytes.to_vec();
    with_capture_owner(move |_| {
        let existing = existing_regular_file_len(&path, "C11 snapshot")?;
        let length = u32::try_from(bytes.len()).map_err(|_| {
            HarnessError::Process("C11 snapshot length exceeded its bounded limit".into())
        })?;
        let frame_bytes = 4_u64.saturating_add(u64::from(length));
        if existing.saturating_add(frame_bytes) > MAX_SNAPSHOT_BYTES as u64 {
            return Err(HarnessError::Process(
                "C11 snapshot exceeded its aggregate bounded limit".into(),
            ));
        }
        let mut file = open_private_append(&path, "C11 snapshot")?;
        file.write_all(&length.to_le_bytes())
            .and_then(|_| file.write_all(&bytes))
            .map_err(|_| HarnessError::Process("C11 snapshot write failed".into()))
    })
}

/// Run `operation` on the capture owner and wait for its result.
fn with_capture_owner<T: Send + 'static>(
    operation: impl FnOnce(&mut CaptureState) -> Result<T> + Send + 'static,
) -> Result<T> {
    let (reply, outcome) = sync_channel(1);
    capture_owner()
        .send(Box::new(move |state| {
            let _ = reply.send(operation(state));
        }))
        .map_err(|_| capture_owner_stopped())?;
    outcome.recv().map_err(|_| capture_owner_stopped())?
}

fn capture_owner_stopped() -> HarnessError {
    HarnessError::Process("C11 capture owner stopped".into())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).map_err(|_| {
        HarnessError::Process("C11 managed-process stream could not be opened".into())
    })?;
    ensure_private_regular_file(&file, "C11 managed-process stream")?;
    file.write_all(bytes)
        .map_err(|_| HarnessError::Process("C11 managed-process stream write failed".into()))
}

fn existing_regular_file_len(path: &Path, label: &str) -> Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(HarnessError::Process(format!(
                    "{label} was not a private regular file"
                )));
            }
            ensure_private_mode(&metadata, label)?;
            Ok(metadata.len())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(_) => Err(HarnessError::Process(format!(
            "{label} metadata could not be read"
        ))),
    }
}

fn open_private_append(path: &Path, label: &str) -> Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options
        .open(path)
        .map_err(|_| HarnessError::Process(format!("{label} could not be opened")))?;
    ensure_private_regular_file(&file, label)?;
    Ok(file)
}

fn ensure_private_regular_file(file: &std::fs::File, label: &str) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| HarnessError::Process(format!("{label} metadata could not be read")))?;
    if !metadata.is_file() {
        return Err(HarnessError::Process(format!(
            "{label} was not a regular file"
        )));
    }
    ensure_private_mode(&metadata, label)
}

fn ensure_private_mode(metadata: &fs::Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(HarnessError::Process(format!(
            "{label} permissions were not private"
        )));
    }
    let _ = metadata;
    Ok(())
}

fn safe_component(value: &str) -> String {
    let mut output = String::with_capacity(value.len().min(64));
    for byte in value.bytes().take(64) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
            output.push(byte as char);
        } else {
            output.push('_');
        }
    }
    if output.is_empty() {
        output.push_str("role");
    }
    output
}

#[cfg(unix)]
pub(crate) fn harden_capture_directory(path: &Path) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|_| HarnessError::Process("C11 capture directory permissions failed".into()))?;
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| HarnessError::Process("C11 capture directory metadata failed".into()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(HarnessError::Process(
            "C11 capture directory was not private".into(),
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(HarnessError::Process(
            "C11 capture directory permissions were not private".into(),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn harden_capture_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CAPTURE_OWNER, TcpTwins, bind_twinned_loopback_udp, bind_twinned_loopback_udp_in,
        capture_dir, hold_tcp_twin_in,
    };
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};

    fn registry() -> TcpTwins {
        TcpTwins::new()
    }

    /// Fresh UDP ports tried before a TCP bind on the same number must succeed.
    const TCP_ON_UDP_NUMBER_ATTEMPTS: usize = 16;

    /// Bind TCP on the port number of a freshly drawn UDP socket.
    ///
    /// Another test or process can already hold the TCP port with that number
    /// (the M7-C122 mechanism itself), so a port refused with `AddrInUse` is
    /// skipped and a fresh UDP port drawn.  Any other error fails at once, and
    /// the test fails when no port in the bound gives a TCP bind, so it cannot
    /// pass without one TCP socket actually sharing a live UDP port number.
    fn bind_tcp_on_a_live_udp_number(
        mut draw_udp: impl FnMut() -> UdpSocket,
    ) -> (UdpSocket, TcpListener) {
        for _ in 0..TCP_ON_UDP_NUMBER_ATTEMPTS {
            let udp = draw_udp();
            let address = udp.local_addr().expect("UDP address");
            match TcpListener::bind(address) {
                Ok(tcp) => return (udp, tcp),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("TCP bind on a UDP port number failed: {error:?}"),
            }
        }
        panic!(
            "no UDP port in {TCP_ON_UDP_NUMBER_ATTEMPTS} attempts left its TCP port number free"
        );
    }

    /// The mechanism behind M7-C122: a live UDP endpoint leaves the TCP port
    /// with the same number free, so a TCP socket can be given it, and a CLI
    /// then prints the same `127.0.0.1:N` text as the UDP sentinel.
    #[test]
    fn a_live_udp_endpoint_leaves_its_tcp_port_number_free() {
        // TCP and UDP port spaces are separate, so a TCP bind on a live UDP
        // port number succeeds whenever no TCP socket already holds it.
        let (udp, tcp) = bind_tcp_on_a_live_udp_number(|| {
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("UDP bind")
        });
        let address = udp.local_addr().expect("UDP address");
        assert_eq!(tcp.local_addr().expect("TCP address"), address);
    }

    #[test]
    fn a_held_twin_takes_the_udp_port_number_out_of_the_tcp_pool() {
        let mut twins = registry();
        let udp = bind_twinned_loopback_udp_in(Some(&mut |address| {
            hold_tcp_twin_in(&mut twins, address)
        }))
        .expect("twinned UDP bind");
        let address = udp.local_addr().expect("UDP address");
        let error = TcpListener::bind(address)
            .expect_err("a held twin must leave no TCP socket able to take this port");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(twins.contains_key(&address));
        // Holding the same endpoint again is idempotent.
        assert!(hold_tcp_twin_in(&mut twins, address).expect("hold again"));
        assert_eq!(twins.len(), 1);
    }

    #[test]
    fn a_port_number_a_tcp_socket_already_holds_is_refused_for_a_redraw() {
        let mut twins = registry();
        // Find a TCP port whose UDP number is also free, then hold it on TCP.
        let (tcp, udp) = (0..64)
            .find_map(|_| {
                let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
                let udp = UdpSocket::bind(tcp.local_addr().ok()?).ok()?;
                Some((tcp, udp))
            })
            .expect("a port free on both TCP and UDP");
        let address: SocketAddr = udp.local_addr().expect("UDP address");
        assert!(
            !hold_tcp_twin_in(&mut twins, address).expect("hold attempt"),
            "a port a TCP socket already holds cannot be twinned"
        );
        assert!(twins.is_empty());
        drop(tcp);
    }

    #[test]
    fn outside_a_c11_child_the_bind_is_one_ordinary_bind() {
        // Nothing is twinned, so the TCP port stays free as before.  A held
        // twin would refuse every attempt with AddrInUse and fail the bound.
        let (udp, tcp) =
            bind_tcp_on_a_live_udp_number(|| bind_twinned_loopback_udp_in(None).expect("UDP bind"));
        assert_eq!(
            tcp.local_addr().expect("TCP address"),
            udp.local_addr().expect("UDP address")
        );
    }

    /// Set only on the subprocess the M7-C166 test spawns.
    const TWIN_GATE_PROBE: &str = "C11_TWIN_GATE_PROBE";
    const TWIN_GATE_CHILD: &str = "c11_capture::tests::m7c166_twin_gate_child";
    /// Printed by the child after its assertions, so the parent can prove the
    /// child test ran rather than being filtered out or skipped.
    const TWIN_GATE_WITNESS: &str = "m7c166-twin-gate-child-ran";

    /// M7-C166: the real gate that decides whether a process is a C11 child.
    ///
    /// `bind_twinned_loopback_udp()` chooses its registry through
    /// `capture_dir()`, which reads `C11_INNER_CAPTURE_DIR`, and a C11 child
    /// creates the process-wide registry's owner once.  So the probe runs in a fresh copy of this
    /// test binary with that variable removed: no other test can have created
    /// the registry there, and the parent's environment cannot leak in.
    ///
    /// The re-exec runs the test binary directly, so a custom Cargo target
    /// runner (`target.<triple>.runner`) is not honoured for the child.
    #[test]
    fn m7c166_outside_a_c11_child_the_real_gate_holds_no_twin() {
        let exe = std::env::current_exe().expect("test binary path");
        let output = std::process::Command::new(exe)
            .args([TWIN_GATE_CHILD, "--exact", "--ignored", "--nocapture"])
            .args(["--test-threads", "1"])
            .env_remove("C11_INNER_CAPTURE_DIR")
            .env(TWIN_GATE_PROBE, "1")
            .output()
            .expect("spawn the twin-gate probe");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "twin-gate probe failed: {stdout}{stderr}"
        );
        assert!(
            stdout.contains(TWIN_GATE_WITNESS) && stdout.contains("test result: ok. 1 passed;"),
            "twin-gate probe did not run: {stdout}{stderr}"
        );
    }

    /// The child half of the M7-C166 test; run only by that test.
    #[test]
    #[ignore = "run as a subprocess by m7c166_outside_a_c11_child_the_real_gate_holds_no_twin"]
    fn m7c166_twin_gate_child() {
        // Only the M7-C166 parent sets the probe.  Under `--include-ignored`
        // this test runs in the ordinary process, where other tests may have
        // created the registry; return without the witness, so the parent's
        // check cannot be satisfied here.
        if std::env::var_os(TWIN_GATE_PROBE).as_deref() != Some(std::ffi::OsStr::new("1")) {
            return;
        }
        assert!(capture_dir().is_none(), "the probe must not be a C11 child");
        // The real entry point, not `bind_twinned_loopback_udp_in(None)`.
        let (udp, tcp) = bind_tcp_on_a_live_udp_number(|| {
            bind_twinned_loopback_udp().expect("UDP bind outside a C11 child")
        });
        assert_eq!(
            tcp.local_addr().expect("TCP address"),
            udp.local_addr().expect("UDP address")
        );
        assert!(
            CAPTURE_OWNER.get().is_none(),
            "outside a C11 child the twin registry's owner must never be created"
        );
        println!("{TWIN_GATE_WITNESS}");
    }
}
