use super::*;

pub struct StatusIpc;

impl StatusIpc {
    pub fn bind(_: &Path) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "relay-local status is supported only on Unix",
        ))
    }

    pub async fn serve_next(&mut self, source: SnapshotSource<'_>) {
        match source {
            SnapshotSource::Single(_relay) => {}
            SnapshotSource::Cluster(_relay) => {}
        }
    }
}

pub(super) async fn query(_: &Path) -> Result<RelayLocalStatus, StatusClientError> {
    Err(StatusClientError)
}
