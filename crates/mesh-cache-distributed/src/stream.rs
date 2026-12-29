//! Incremental verification for large objects.
//!
//! Give each speculative read a private, empty stage. Its destructor must
//! discard uncommitted data, including on cancellation. Only promote the
//! winning [Verified] stage. The caller owns durability and atomic rename.
//! Reserve space separately for each concurrent stage until it is dropped.

use std::{fmt, io};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};

/// Check against a trusted manifest. Keep both synchronous operations bounded.
pub trait Verifier {
    fn update(&mut self, chunk: &[u8]);
    fn finish(self) -> bool;
}

/// A private stage after length, integrity and flush checks.
#[derive(Debug)]
pub struct Verified<W> {
    stage: W,
    bytes: u64,
}

impl<W> Verified<W> {
    pub fn bytes_written(&self) -> u64 {
        self.bytes
    }

    /// Borrow the flushed private stage while retaining verification state.
    pub fn as_inner(&self) -> &W {
        &self.stage
    }

    /// Take the stage for publication after this read wins.
    pub fn into_inner(self) -> W {
        self.stage
    }
}

#[derive(Debug)]
pub enum VerifyError {
    Io(io::Error),
    Deadline,
    TooLarge,
    Truncated,
    Rejected,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cache transfer failed: {error}"),
            Self::Deadline => f.write_str("cache transfer deadline elapsed"),
            Self::TooLarge => f.write_str("object exceeds allowed or declared length"),
            Self::Truncated => f.write_str("object ended before declared length"),
            Self::Rejected => f.write_str("object failed verification"),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for VerifyError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Require exactly the declared length and EOF on an object-delimited stream.
/// Set the maximum independently of any untrusted length. The EOF probe can
/// consume one excess byte. Cancellation drops the reader and private stage.
/// One deadline includes verification, the EOF probe and flushing.
pub async fn verify_to_stage<R, W>(
    mut reader: R,
    mut stage: W,
    mut verifier: impl Verifier,
    expected: u64,
    maximum: u64,
    deadline: Instant,
) -> Result<Verified<W>, VerifyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let check_time = || {
        if Instant::now() >= deadline {
            Err(VerifyError::Deadline)
        } else {
            Ok(())
        }
    };
    check_time()?;
    if expected > maximum {
        return Err(VerifyError::TooLarge);
    }
    let transfer = async move {
        const CHUNK: u64 = 32 * 1024;
        let mut buf = vec![0; expected.clamp(1, CHUNK) as usize];
        let mut remaining = expected;
        loop {
            check_time()?;
            let limit = remaining.clamp(1, CHUNK) as usize;
            let count = reader.read(&mut buf[..limit]).await?;
            if count == 0 {
                if remaining != 0 {
                    return Err(VerifyError::Truncated);
                }
                break;
            }
            if remaining == 0 {
                return Err(VerifyError::TooLarge);
            }
            verifier.update(&buf[..count]);
            check_time()?;
            stage.write_all(&buf[..count]).await?;
            remaining -= count as u64;
            tokio::task::yield_now().await;
        }
        if !verifier.finish() {
            return Err(VerifyError::Rejected);
        }
        check_time()?;
        stage.flush().await?;
        check_time()?;
        Ok(Verified {
            stage,
            bytes: expected,
        })
    };
    timeout_at(deadline, transfer)
        .await
        .map_err(|_| VerifyError::Deadline)?
}
