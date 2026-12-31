use super::*;

pub struct StatusIpc;

impl StatusIpc {
    pub fn bind(_: &Path) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "relay-local status is supported only on Unix",
        ))
    }

    pub async fn serve_next(&mut self, _: SnapshotSource<'_>) {}
}

pub(super) async fn query(_: &Path) -> Result<RelayLocalStatus, StatusClientError> {
    Err(StatusClientError::Unsupported)
}
