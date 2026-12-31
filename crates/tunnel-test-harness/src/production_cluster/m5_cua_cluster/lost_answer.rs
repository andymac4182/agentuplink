//! Attribute one lost answer between two externally requested snapshots.
//!
//! The parent verifies both relays and the same committed owner rotation.
//! The consumer waits for each acknowledgement before making another call.

use super::{HarnessError, RelaySnapshot, Result, write_private_new};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

type Ids = BTreeSet<String>;

fn fail(reason: &str) -> HarnessError {
    HarnessError::Process(format!("M5 lost-answer proof: {reason}"))
}

#[derive(Clone)]
pub(super) struct Paths {
    before_request: PathBuf,
    before_ready: PathBuf,
    after_request: PathBuf,
    after_ready: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Checkpoint {
    Before,
    After,
}

impl Paths {
    pub(super) fn in_output_dir(dir: &Path) -> Self {
        Self {
            before_request: dir.join("lost-before.request"),
            before_ready: dir.join("lost-before.ready"),
            after_request: dir.join("lost-after.request"),
            after_ready: dir.join("lost-after.ready"),
        }
    }

    pub(super) fn coordination_paths(&self) -> [&PathBuf; 4] {
        [
            &self.before_request,
            &self.before_ready,
            &self.after_request,
            &self.after_ready,
        ]
    }

    /// Requests remain in the private run directory until teardown. Read
    /// the later marker first, so a concurrent publication waits one poll.
    pub(super) fn requested(&self, nonce: &str) -> Result<Option<Checkpoint>> {
        let after = marker(&self.after_request, nonce)?;
        let before = marker(&self.before_request, nonce)?;
        match (before, after) {
            (false, false) => Ok(None),
            (true, false) => Ok(Some(Checkpoint::Before)),
            (true, true) => Ok(Some(Checkpoint::After)),
            (false, true) => Err(fail("after marker precedes before marker")),
        }
    }

    pub(super) fn acknowledge(&self, checkpoint: Checkpoint, nonce: &str) -> Result<()> {
        let path = match checkpoint {
            Checkpoint::Before => &self.before_ready,
            Checkpoint::After => &self.after_ready,
        };
        write_private_new(path, format!("{nonce}\n").as_bytes())
    }
}

pub(super) fn marker(path: &Path, nonce: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(HarnessError::Io(error)),
        Ok(meta) if !meta.is_file() => return Err(fail("invalid checkpoint file type")),
        Ok(_) => {}
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(HarnessError::Io)?
        .take(14)
        .read_to_end(&mut bytes)
        .map_err(HarnessError::Io)?;
    if bytes != format!("{nonce}\n").as_bytes() {
        return Err(fail("wrong checkpoint nonce"));
    }
    Ok(true)
}

#[derive(Default)]
struct Endpoint {
    observed: Ids,
    complete: Ids,
    busy: bool,
}

impl Endpoint {
    fn record(&mut self, id: Option<&str>, complete: bool) -> Result<()> {
        let id = id
            .filter(|id| !id.is_empty())
            .ok_or_else(|| fail("missing request ID"))?;
        if !self.observed.insert(id.to_owned()) {
            return Err(fail("duplicate request ID"));
        }
        if complete {
            self.complete.insert(id.to_owned());
        }
        Ok(())
    }

    fn read(snapshot: &RelaySnapshot, role: &str) -> Result<Self> {
        let http = &snapshot.http_forward;
        if http.unavailable
            || http.diagnostic_reads_refused != 0
            || http.diagnostic_records_dropped != 0
            || u64::try_from(http.exchanges.len()).ok() != Some(http.exchanges_recorded)
        {
            return Err(fail("incomplete or evicted diagnostics"));
        }
        let mut result = Self {
            busy: http.live_peer_hops.iter().any(|hop| hop.role == role),
            ..Self::default()
        };
        for row in http.exchanges.iter().filter(|row| row.role == role) {
            result.busy |= row.request_outcome == "pending" || row.response_outcome == "pending";
            result.record(
                row.request_id.as_deref(),
                row.request_outcome == "complete" && row.response_outcome == "complete",
            )?;
        }
        Ok(result)
    }
}

/// Both histories are bounded by the relay diagnostic rings. A click may
/// appear on one side first because snapshots are taken sequentially.
pub(super) struct Pair {
    ingress: Endpoint,
    owner: Endpoint,
}

impl Pair {
    pub(super) fn read(ingress: &RelaySnapshot, owner: &RelaySnapshot) -> Result<Self> {
        Ok(Self {
            ingress: Endpoint::read(ingress, "ingress_remote")?,
            owner: Endpoint::read(owner, "owner_peer")?,
        })
    }

    fn settled(&self) -> bool {
        !self.ingress.busy
            && !self.owner.busy
            && self.ingress.observed == self.owner.observed
            && self.ingress.complete == self.owner.complete
    }

    fn retains(&self, ids: &Ids) -> bool {
        ids.is_subset(&self.ingress.observed) && ids.is_subset(&self.owner.observed)
    }
}

#[derive(Default)]
pub(super) enum Protocol {
    #[default]
    Waiting,
    Armed(Ids),
    Witnessed {
        through_click: Ids,
        id: String,
    },
}

impl Protocol {
    /// Each transition emits at most one acknowledgement. The caller
    /// snapshots both endpoints *after* sampling the marker for this poll.
    pub(super) fn step(
        &mut self,
        checkpoint: Checkpoint,
        pre_rotation: &Ids,
        pair: Pair,
    ) -> Result<Option<Checkpoint>> {
        match (&*self, checkpoint) {
            (Self::Waiting, Checkpoint::Before) => {
                if !pair.settled() {
                    return Ok(None);
                }
                if pre_rotation.is_empty()
                    || !pre_rotation.is_subset(&pair.ingress.complete)
                    || pair.ingress.complete == *pre_rotation
                {
                    return Err(fail("missing pre- or post-rotation exchanges"));
                }
                *self = Self::Armed(pair.ingress.observed);
            }
            (Self::Armed(baseline), phase) => {
                if !pair.retains(baseline) {
                    return Err(fail("baseline request IDs disappeared"));
                }
                let mut added = pair
                    .ingress
                    .observed
                    .union(&pair.owner.observed)
                    .filter(|id| !baseline.contains(*id));
                let Some(id) = added.next() else {
                    return Ok(None);
                };
                if added.next().is_some() {
                    return Err(fail("more than one request between snapshots"));
                }
                if phase == Checkpoint::Before || !pair.settled() {
                    return Ok(None);
                }
                if !pair.ingress.complete.contains(id) {
                    return Err(fail("the new exchange did not complete on both relays"));
                }
                *self = Self::Witnessed {
                    id: id.clone(),
                    through_click: pair.ingress.observed,
                };
            }
            (Self::Witnessed { .. }, Checkpoint::After) => return Ok(None),
            _ => return Err(fail("checkpoints out of order")),
        }
        Ok(Some(checkpoint))
    }

    pub(super) fn finish(&self, pair: Pair) -> Result<&str> {
        let Self::Witnessed { through_click, id } = self else {
            return Err(fail("no witnessed lost answer"));
        };
        // The only subsequent calls are the fresh capture and lease release.
        if !pair.settled()
            || !pair.retains(through_click)
            || !pair.ingress.complete.contains(id)
            || pair.ingress.observed.difference(through_click).count() != 2
            || pair.ingress.complete.difference(through_click).count() != 2
        {
            return Err(fail(
                "final evidence lost the click or its two follow-up calls",
            ));
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Checkpoint::{After, Before};

    const PRE: &[&str] = &["pre"];
    const BASE: &[&str] = &["pre", "normal"];
    const CLICK: &[&str] = &["pre", "normal", "click"];
    const END: &[&str] = &["pre", "normal", "click", "capture", "release"];
    const NONCE: &str = "a1b2c3d4e5f6";

    fn pair(ids: &[&str]) -> Pair {
        let side = || {
            let mut endpoint = Endpoint::default();
            for id in ids {
                endpoint.record(Some(id), true).unwrap();
            }
            endpoint
        };
        Pair {
            ingress: side(),
            owner: side(),
        }
    }

    fn pre() -> Ids {
        pair(PRE).ingress.complete
    }

    fn armed() -> Protocol {
        let mut state = Protocol::Waiting;
        assert_eq!(
            state.step(Before, &pre(), pair(BASE)).unwrap(),
            Some(Before)
        );
        state
    }

    #[test]
    fn requests_are_run_bound_ordered_and_acknowledged_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::in_output_dir(dir.path());
        assert_eq!(paths.requested(NONCE).unwrap(), None);
        fs::write(&paths.after_request, format!("{NONCE}\n")).unwrap();
        assert!(paths.requested(NONCE).is_err());
        for wrong in ["000000000000\n", NONCE, "a1b2c3d4e5f6\nextra"] {
            fs::write(&paths.before_request, wrong).unwrap();
            assert!(paths.requested(NONCE).is_err());
        }
        fs::write(&paths.before_request, format!("{NONCE}\n")).unwrap();
        assert_eq!(paths.requested(NONCE).unwrap(), Some(After));
        paths.acknowledge(Before, NONCE).unwrap();
        assert!(paths.acknowledge(Before, NONCE).is_err());
        assert_eq!(
            fs::read_to_string(&paths.before_ready).unwrap(),
            format!("{NONCE}\n")
        );
    }

    #[test]
    fn rejects_missing_duplicate_and_extra_ids() {
        let mut side = Endpoint::default();
        assert!(side.record(None, false).is_err());
        assert!(side.record(Some(""), true).is_err());
        side.record(Some("x"), false).unwrap();
        assert!(side.record(Some("x"), true).is_err());
        assert!(Protocol::Waiting.step(After, &pre(), pair(CLICK)).is_err());
        assert!(Protocol::Waiting.step(Before, &pre(), pair(PRE)).is_err());
        assert!(armed().step(After, &pre(), pair(END)).is_err());
        assert!(
            armed()
                .step(After, &pre(), pair(&["normal", "click"]))
                .is_err()
        );
        let mut crossed = pair(CLICK);
        crossed.owner = pair(&["pre", "normal", "other"]).owner;
        assert!(armed().step(After, &pre(), crossed).is_err());
        let mut incomplete = pair(CLICK);
        incomplete.ingress.complete.remove("click");
        incomplete.owner.complete.remove("click");
        assert!(armed().step(After, &pre(), incomplete).is_err());
    }

    #[test]
    fn transitions_wait_for_both_completions_and_preserve_follow_ups() {
        let mut state = armed();
        assert!(state.finish(pair(END)).is_err());
        assert_eq!(state.step(Before, &pre(), pair(CLICK)).unwrap(), None);
        let mut lagging = pair(CLICK);
        lagging.ingress = pair(BASE).ingress;
        assert_eq!(state.step(After, &pre(), lagging).unwrap(), None);
        let mut busy = pair(CLICK);
        busy.owner.busy = true;
        assert_eq!(state.step(After, &pre(), busy).unwrap(), None);
        assert_eq!(state.step(After, &pre(), pair(CLICK)).unwrap(), Some(After));
        assert_eq!(state.step(After, &pre(), pair(END)).unwrap(), None);
        assert!(state.step(Before, &pre(), pair(CLICK)).is_err());
        assert!(state.finish(pair(CLICK)).is_err());
        assert!(
            state
                .finish(pair(&["pre", "normal", "other", "capture", "release"]))
                .is_err()
        );
        assert!(
            state
                .finish(pair(&[
                    "pre", "normal", "click", "retry", "capture", "release"
                ]))
                .is_err()
        );
        assert_eq!(state.finish(pair(END)).unwrap(), "click");
    }
}
