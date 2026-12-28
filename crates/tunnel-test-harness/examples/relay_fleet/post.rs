//! Opt-in synthetic POSTs for the single-relay fleet. The two ends reproduce
//! a byte stream from the request target and their own view of the exit.

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Body;
use uuid::Uuid;

use crate::{DOMAIN, Failure};

const SIZES: std::ops::RangeInclusive<usize> = 64..=65_536;
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// The exit sets this Host on its fixed loopback origin. It is never a dial target.
pub(super) fn private_host(device: Uuid, service: Uuid) -> String {
    format!("{}.{}.{DOMAIN}", device.simple(), service.simple())
}

pub(super) fn check_sizes(up: usize, down: usize) -> Result<(), Failure> {
    if !SIZES.contains(&up) || !SIZES.contains(&down) {
        return Err("verified POSTs require 64 to 65536 bytes each way".into());
    }
    Ok(())
}

/// A fresh ID per call process, including a second concurrent sign-in.
#[derive(Clone, Copy)]
pub(super) struct Run {
    id: Uuid,
    up: usize,
    down: usize,
}

impl Run {
    pub(super) fn start(
        up: usize,
        down: usize,
        total: u64,
        callers: usize,
    ) -> Result<Self, Failure> {
        check_sizes(up, down)?;
        if total == 0 || callers == 0 {
            return Err("verified POSTs require positive rate, seconds and callers".into());
        }
        Ok(Self {
            id: Uuid::new_v4(),
            up,
            down,
        })
    }

    fn path(self, index: u64) -> String {
        format!("/{}/{}/{}/{index}", self.down, self.up, self.id.simple())
    }

    pub(super) fn request(self, index: u64, host: &str) -> (String, Bytes, Pattern) {
        let path = self.path(index);
        let (upload, reply) = self.patterns(&path, host);
        (path, upload.bytes(), reply)
    }

    fn patterns(self, path: &str, host: &str) -> (Pattern, Pattern) {
        // Use the existing test dependency as a deterministic byte generator.
        // Every block varies with position, even far beyond the call ID.
        let pattern = |direction: u8, size| Pattern {
            size,
            reader: blake3::Hasher::new()
                .update(&[direction])
                .update(path.as_bytes())
                .update(&[0])
                .update(host.as_bytes())
                .finalize_xof(),
        };
        (pattern(b'U', self.up), pattern(b'D', self.down))
    }
}

pub(super) struct Pattern {
    size: usize,
    reader: blake3::OutputReader,
}

impl Pattern {
    fn bytes(mut self) -> Bytes {
        let mut bytes = vec![0; self.size];
        self.reader.fill(&mut bytes);
        bytes.into()
    }

    // Keep scratch space out of the suspended future. No second complete
    // body, collected frames or retained per-call receipts.
    fn matches_data(&mut self, data: &[u8]) -> bool {
        if data.len() > self.size {
            return false;
        }
        self.size -= data.len();
        let mut scratch = [0; 4096];
        for part in data.chunks(scratch.len()) {
            self.reader.fill(&mut scratch[..part.len()]);
            if part != &scratch[..part.len()] {
                return false;
            }
        }
        true
    }

    async fn matches(mut self, mut body: impl Body<Data = Bytes> + Unpin) -> bool {
        // Check through EOF. A read error, extra byte or trailers after the
        // expected length still invalidates the entire exchange.
        while let Some(frame) = body.frame().await {
            // Ready empty frames must still give the timeout a turn.
            tokio::task::consume_budget().await;
            let Some(data) = frame.ok().and_then(|frame| frame.into_data().ok()) else {
                return false;
            };
            if !data.is_empty() && !self.matches_data(&data) {
                return false;
            }
        }
        self.size == 0
    }

    pub(super) async fn check(
        self,
        response: Response<impl Body<Data = Bytes> + Unpin>,
    ) -> Result<(), Failure> {
        if response.status() != StatusCode::OK {
            return Err("verified POST refused".into());
        }
        if !self.matches(response.into_body()).await {
            return Err("invalid verified POST reply".into());
        }
        Ok(())
    }
}

fn expected<B>(request: &Request<B>) -> Option<(Pattern, Pattern)> {
    let path = request.uri().path();
    if request.method() != Method::POST || request.uri().query().is_some() || path.len() > 80 {
        return None;
    }
    let mut fields = path.strip_prefix('/')?.split('/');
    let down = fields.next()?.parse().ok()?;
    let up = fields.next()?.parse().ok()?;
    let id = Uuid::parse_str(fields.next()?).ok()?;
    let index = fields.next()?.parse().ok()?;
    let run = Run { id, up, down };
    if !SIZES.contains(&up) || !SIZES.contains(&down) || id.is_nil() || run.path(index) != path {
        return None;
    }
    let hosts = request.headers().get_all(header::HOST);
    let mut hosts = hosts.iter();
    let host = hosts.next()?.to_str().ok()?;
    if host.is_empty() || hosts.next().is_some() {
        return None;
    }
    Some(run.patterns(path, host))
}

/// Never return a success before the origin has read and checked the whole upload.
pub(super) async fn answer(request: Request<impl Body<Data = Bytes> + Unpin>) -> Response<Bytes> {
    let mut refusal = Response::new(Bytes::new());
    *refusal.status_mut() = StatusCode::BAD_REQUEST;
    let Some((upload, reply)) = expected(&request) else {
        return refusal;
    };
    match tokio::time::timeout(UPLOAD_TIMEOUT, upload.matches(request.into_body())).await {
        Ok(true) => Response::new(reply.bytes()),
        Ok(false) => refusal,
        Err(_) => {
            *refusal.status_mut() = StatusCode::REQUEST_TIMEOUT;
            refusal
        }
    }
}

/// A partial run must not look like a verified measurement to the driver.
pub(super) trait FleetSummary: Sized {
    fn for_run(self, expected_posts: Option<u64>) -> Result<Self, Failure>;
}

impl FleetSummary for serde_json::Value {
    fn for_run(mut self, expected_posts: Option<u64>) -> Result<Self, Failure> {
        if let Some(total) = expected_posts {
            if total == 0
                || self["asked"].as_u64() != Some(total)
                || self["answered"].as_u64() != Some(total)
                || !self["failures"]
                    .as_object()
                    .is_some_and(|failures| failures.is_empty())
            {
                return Err("not all synthetic POSTs were verified".into());
            }
            self["verified_posts"] = total.into();
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests;
