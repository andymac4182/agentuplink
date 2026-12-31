use super::*;
use crate::local_status::schema::{
    StatusErrorCode, WireResponse, is_within_response_limit, trim_one_row,
};
use std::{
    fs::{self, File, Metadata},
    os::{
        fd::AsFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
        },
    },
    path::PathBuf,
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

pub(super) type SocketIdentity = (u64, u64);

/// One owner-only listener. It accepts and handles one request at a time;
/// the caller keeps it in the serve supervisor's select loop, so shutdown
/// drops and joins the operation with no detached status task.
pub struct StatusIpc {
    listener: UnixListener,
    path: PathBuf,
    identity: SocketIdentity,
    uid: u32,
    last_snapshot: Option<Instant>,
}

impl StatusIpc {
    pub fn bind(path: &Path) -> io::Result<Self> {
        check_path_length(path)?;
        let uid = effective_uid();
        check_directory(path, uid)?;
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(io::Error::other("relay status socket path already exists")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(io::Error::other("relay status socket path is unreadable")),
        }
        let listener = UnixListener::bind(path)
            .map_err(|_| io::Error::other("relay status socket could not be bound"))?;
        let socket_file = match duplicate_socket_file(&listener) {
            Ok(file) => file,
            Err(_) => {
                drop(listener);
                return Err(io::Error::other(
                    "relay status socket identity is unavailable",
                ));
            }
        };
        let socket_metadata = match socket_file.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                drop(listener);
                return Err(io::Error::other(
                    "relay status socket identity is unavailable",
                ));
            }
        };
        if !socket_metadata.file_type().is_socket() || socket_metadata.uid() != uid {
            drop(listener);
            return Err(io::Error::other("relay status socket identity is unsafe"));
        }
        let identity = socket_identity(&socket_metadata);
        if verify_bound_socket_path(path, identity, uid).is_err() {
            drop(listener);
            return Err(io::Error::other("relay status socket changed after bind"));
        }
        if socket_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .is_err()
        {
            cleanup_socket_if_matches(path, identity);
            drop(listener);
            return Err(io::Error::other(
                "relay status socket mode could not be set",
            ));
        }
        let metadata = match verify_bound_socket_path(path, identity, uid) {
            Ok(metadata) => metadata,
            Err(_) => {
                cleanup_socket_if_matches(path, identity);
                drop(listener);
                return Err(io::Error::other("relay status socket vanished after bind"));
            }
        };
        if metadata.permissions().mode() & 0o077 != 0 {
            cleanup_socket_if_matches(path, identity);
            drop(listener);
            return Err(io::Error::other(
                "relay status socket permissions are unsafe",
            ));
        }
        Ok(Self {
            listener,
            path: path.to_owned(),
            identity,
            uid,
            last_snapshot: None,
        })
    }

    pub async fn serve_next(&mut self, source: SnapshotSource<'_>) {
        let (stream, _) = match self.listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                return;
            }
        };
        let authorized = stream
            .peer_cred()
            .is_ok_and(|credentials| peer_is_authorized(credentials.uid(), self.uid));
        if !authorized {
            return;
        }
        let last_snapshot = &mut self.last_snapshot;
        let _ = tokio::time::timeout(IO_TIMEOUT, async move {
            answer(stream, source, last_snapshot).await
        })
        .await;
    }
}

impl Drop for StatusIpc {
    fn drop(&mut self) {
        cleanup_socket_if_matches(&self.path, self.identity);
    }
}

async fn answer(
    mut stream: UnixStream,
    source: SnapshotSource<'_>,
    last_snapshot: &mut Option<Instant>,
) -> io::Result<()> {
    let mut request = [0_u8; REQUEST.len()];
    if stream.read_exact(&mut request).await.is_err() {
        return Ok(());
    }
    if &request != REQUEST {
        return write_response(&mut stream, Err(StatusErrorCode::InvalidRequest)).await;
    }
    let now = Instant::now();
    if last_snapshot.is_some_and(|last| now.saturating_duration_since(last) < MIN_SNAPSHOT_INTERVAL)
    {
        return write_response(&mut stream, Err(StatusErrorCode::RateLimited)).await;
    }
    *last_snapshot = Some(now);
    match source.read().await {
        Ok((relay, membership)) => {
            let status = super::schema::project(&relay, membership.as_ref());
            write_response(&mut stream, Ok(status)).await
        }
        Err(()) => write_response(&mut stream, Err(StatusErrorCode::SnapshotUnavailable)).await,
    }
}

pub(super) fn encode_response(
    result: Result<RelayLocalStatus, StatusErrorCode>,
) -> io::Result<Vec<u8>> {
    let mut response = WireResponse {
        schema_version: super::schema::SCHEMA_VERSION,
        result,
    };
    let mut bytes = match serde_json::to_vec(&response) {
        Ok(bytes) => bytes,
        Err(_) => {
            response.result = Err(StatusErrorCode::SnapshotUnavailable);
            serde_json::to_vec(&response)
                .map_err(|_| io::Error::other("relay status response could not be encoded"))?
        }
    };
    if is_within_response_limit(bytes.len()) {
        return Ok(bytes);
    }
    let mut status =
        match std::mem::replace(&mut response.result, Err(StatusErrorCode::ResponseTooLarge)) {
            Ok(status) => status,
            Err(_) => return Ok(bytes),
        };
    loop {
        if !trim_one_row(&mut status) {
            break;
        }
        response.result = Ok(status);
        bytes = serde_json::to_vec(&response)
            .map_err(|_| io::Error::other("relay status response could not be encoded"))?;
        if is_within_response_limit(bytes.len()) {
            return Ok(bytes);
        }
        status =
            match std::mem::replace(&mut response.result, Err(StatusErrorCode::ResponseTooLarge)) {
                Ok(status) => status,
                Err(_) => break,
            };
    }
    response.result = Err(StatusErrorCode::ResponseTooLarge);
    serde_json::to_vec(&response)
        .map_err(|_| io::Error::other("relay status error could not be encoded"))
}

async fn write_response(
    stream: &mut UnixStream,
    result: Result<RelayLocalStatus, StatusErrorCode>,
) -> io::Result<()> {
    let bytes = encode_response(result)?;
    stream.write_all(&bytes).await?;
    stream.shutdown().await
}

pub(super) async fn query(path: &Path) -> Result<RelayLocalStatus, StatusClientError> {
    query_for_uid(path, effective_uid(), IO_TIMEOUT).await
}

pub(super) async fn query_for_uid(
    path: &Path,
    expected_server_uid: u32,
    timeout: Duration,
) -> Result<RelayLocalStatus, StatusClientError> {
    check_path_length(path).map_err(|_| StatusClientError::InvalidPath)?;
    check_socket_file(path, effective_uid())?;
    tokio::time::timeout(timeout, async {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    StatusClientError::Absent
                }
                io::ErrorKind::PermissionDenied => StatusClientError::Unauthorized,
                _ => StatusClientError::Io,
            })?;
        let peer = stream.peer_cred().map_err(|_| StatusClientError::Io)?;
        if !peer_is_authorized(peer.uid(), expected_server_uid) {
            return Err(StatusClientError::Unauthorized);
        }
        stream
            .write_all(REQUEST)
            .await
            .map_err(|_| StatusClientError::Io)?;
        let mut response = Vec::new();
        let mut limited = (&mut stream).take(MAX_RESPONSE_BYTES as u64 + 1);
        limited
            .read_to_end(&mut response)
            .await
            .map_err(|_| StatusClientError::Io)?;
        if response.len() > MAX_RESPONSE_BYTES {
            return Err(StatusClientError::Malformed);
        }
        if response.is_empty() {
            return Err(StatusClientError::Unauthorized);
        }
        let response: WireResponse =
            serde_json::from_slice(&response).map_err(|_| StatusClientError::Malformed)?;
        if response.schema_version != super::schema::SCHEMA_VERSION {
            return Err(StatusClientError::Malformed);
        }
        response.result.map_err(map_status_error)
    })
    .await
    .map_err(|_| StatusClientError::Timeout)?
}

fn map_status_error(error: StatusErrorCode) -> StatusClientError {
    match error {
        StatusErrorCode::RateLimited => StatusClientError::RateLimited,
        StatusErrorCode::SnapshotUnavailable => StatusClientError::SnapshotUnavailable,
        StatusErrorCode::ResponseTooLarge => StatusClientError::ResponseTooLarge,
        StatusErrorCode::InvalidRequest => StatusClientError::Malformed,
    }
}

fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(test)]
pub(super) fn test_effective_uid() -> u32 {
    effective_uid()
}

pub(super) fn peer_is_authorized(peer_uid: u32, expected_uid: u32) -> bool {
    peer_uid == expected_uid
}

fn check_path_length(path: &Path) -> io::Result<()> {
    if path.as_os_str().as_bytes().len() > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::other("relay status socket path is too long"));
    }
    Ok(())
}

fn check_directory(path: &Path, uid: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let metadata = fs::metadata(parent)
        .map_err(|_| io::Error::other("relay status socket directory is unavailable"))?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.permissions().mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "relay status socket directory permissions are unsafe",
        ));
    }
    Ok(())
}

fn check_socket_file(path: &Path, uid: u32) -> Result<(), StatusClientError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => StatusClientError::Absent,
        _ => StatusClientError::Io,
    })?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(StatusClientError::Unauthorized);
    }
    Ok(())
}

fn duplicate_socket_file(listener: &UnixListener) -> io::Result<File> {
    Ok(File::from(listener.as_fd().try_clone_to_owned()?))
}

fn socket_identity(metadata: &Metadata) -> SocketIdentity {
    (metadata.dev(), metadata.ino())
}

pub(super) fn verify_bound_socket_path(
    path: &Path,
    identity: SocketIdentity,
    uid: u32,
) -> io::Result<Metadata> {
    verify_bound_socket_path_with(path, identity, uid, |path| fs::symlink_metadata(path))
}

pub(super) fn verify_bound_socket_path_with(
    path: &Path,
    identity: SocketIdentity,
    uid: u32,
    read_metadata: impl FnOnce(&Path) -> io::Result<Metadata>,
) -> io::Result<Metadata> {
    let metadata = match read_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => {
            cleanup_socket_if_matches(path, identity);
            return Err(io::Error::other("relay status socket path is unavailable"));
        }
    };
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid
        || socket_identity(&metadata) != identity
    {
        cleanup_socket_if_matches(path, identity);
        return Err(io::Error::other(
            "relay status socket path changed after bind",
        ));
    }
    Ok(metadata)
}

pub(super) fn cleanup_socket_if_matches(path: &Path, identity: SocketIdentity) {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_socket()
        && socket_identity(&metadata) == identity
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
pub(super) fn test_socket_identity(listener: &UnixListener) -> SocketIdentity {
    let metadata = duplicate_socket_file(listener)
        .and_then(|file| file.metadata())
        .expect("read bound socket file metadata");
    socket_identity(&metadata)
}
