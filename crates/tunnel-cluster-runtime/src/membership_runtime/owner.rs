use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::Future,
    pin::Pin,
    sync::{Arc, Weak},
    time::Instant,
};

use chrono::{DateTime, Utc};
use tokio::sync::{Notify, mpsc};
use tunnel_catalog::SignedMembershipRecord as CatalogMembershipRecord;
use tunnel_cluster::membership::{MembershipError, MembershipVerifier, MembershipVersionState};

use crate::membership_version_state::{MembershipVersionStateStoreError, SaveTiming, elapsed_ms};

use super::{
    AdmissionEdge, Admitted, CheckpointAuthorityError, CheckpointRequest, CheckpointResponse,
    Command, GatedCommand, InstallIdentity, LocalKeyApproval, LocalMembershipGap,
    MAX_CHECKPOINT_BYTES, MAX_GATED_COMMANDS, MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT,
    MAX_MEMBERSHIP_RECORDS, MembershipOwnerState, MembershipReadiness, MembershipRuntimeError,
    MembershipSourceError, MembershipUnreadyReason, PeerIdentity, PeerInvalidationCallback,
    PeerInvalidationReason, PublishedState, ReconcileReply, RuntimeState, Shared, SwitchAnswer,
    TrustWindow, VerifiedCheckpoint, local_key_approval_at, map_checkpoint_error,
    monotonic_deadline, trust_window_expired,
};

/// What the checkpoint fetch of one reconciliation pass produced.
pub(super) struct FetchedCheckpoint {
    nonce: String,
    request_started_wall: DateTime<Utc>,
    request_started_mono: Instant,
    response: CheckpointResponse,
    checkpoint_received_wall: DateTime<Utc>,
}

/// A candidate that verified a checkpoint and concluded unready.
pub(super) struct UnreadyInstall {
    pub(super) verifier: MembershipVerifier,
    pub(super) reason: MembershipUnreadyReason,
    pub(super) checkpoint: VerifiedCheckpoint,
    pub(super) invalidation_reason: PeerInvalidationReason,
}

/// A candidate that concluded `Ready`.
pub(super) struct ReadyInstall {
    pub(super) verifier: MembershipVerifier,
    pub(super) checkpoint: VerifiedCheckpoint,
    pub(super) trust: TrustWindow,
    pub(super) records_received_wall: DateTime<Utc>,
    pub(super) records_received_mono: Instant,
}

/// How one reconciliation pass concluded.  The pass itself changes no
/// membership state: the owning task installs its conclusion in one step.
pub(super) enum PassConclusion {
    /// The pass failed before it had a candidate to install.
    Failed(MembershipRuntimeError),
    /// The candidate is installed as unready and the pass reports `error`.
    Unready(Box<UnreadyInstall>, MembershipRuntimeError),
    /// The candidate is installed as `Ready`.
    Ready(Box<ReadyInstall>),
}

/// What a pass observed and persisted besides its conclusion.
pub(super) struct PassNotes {
    /// The version fences last written to the durable store.  Only passes
    /// write the store, and at most one pass is in flight.
    pub(super) last_persisted: Option<MembershipVersionState>,
    /// The local-membership gap this pass concluded, if any (M7-C182).
    pub(super) local_gap: Option<LocalMembershipGap>,
    /// Whether this pass saw the signature of a shared publisher outage: a
    /// fresh checkpoint, but no record for any node it names still inside
    /// its signed lifetime (M7-C186).
    pub(super) publisher_outage: bool,
}

pub(super) struct PassOutput {
    pub(super) conclusion: PassConclusion,
    pub(super) notes: PassNotes,
}

impl Shared {
    pub(super) fn local_serving_spki(&self) -> Option<String> {
        self.local_serving_spki.borrow().clone()
    }

    /// The first stage of a pass: obtain a fresh nonce-bound checkpoint.  It
    /// reads no membership state.
    async fn fetch_stage(self: Arc<Self>) -> FetchStageOutput {
        let fetched = self.fetch().await;
        (self, fetched)
    }

    async fn fetch(&self) -> Result<FetchedCheckpoint, MembershipRuntimeError> {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let request = CheckpointRequest {
            deployment_id: self.config.deployment_id.clone(),
            deployment_incarnation: self.config.deployment_incarnation.clone(),
            nonce: nonce.clone(),
        };
        let request_started_wall = Utc::now();
        let request_started_mono = Instant::now();
        let response = self.fetch_checkpoint(request).await?;
        let checkpoint_received_wall = Utc::now();
        Ok(FetchedCheckpoint {
            nonce,
            request_started_wall,
            request_started_mono,
            response,
            checkpoint_received_wall,
        })
    }

    /// The second stage of a pass: verify the checkpoint and the catalog
    /// records against `candidate_verifier`, a copy of the live verifier the
    /// owning task took when the checkpoint arrived, and conclude.
    ///
    /// All verification is staged against that copy. Existing verified
    /// bindings remain usable while a candidate is being persisted; only the
    /// successful, durable candidate is swapped into live state, by the
    /// owning task, when this stage returns.
    async fn verify_stage(
        self: Arc<Self>,
        fetched: FetchedCheckpoint,
        candidate_verifier: MembershipVerifier,
        last_persisted: Option<MembershipVersionState>,
    ) -> PassOutput {
        let mut notes = PassNotes {
            last_persisted,
            local_gap: None,
            publisher_outage: false,
        };
        let conclusion = self
            .conclude(fetched, candidate_verifier, &mut notes)
            .await
            .unwrap_or_else(PassConclusion::Failed);
        PassOutput { conclusion, notes }
    }

    async fn conclude(
        &self,
        fetched: FetchedCheckpoint,
        mut candidate_verifier: MembershipVerifier,
        notes: &mut PassNotes,
    ) -> Result<PassConclusion, MembershipRuntimeError> {
        let FetchedCheckpoint {
            nonce,
            request_started_wall,
            request_started_mono,
            response,
            checkpoint_received_wall,
        } = fetched;
        let checkpoint = candidate_verifier
            .verify_checkpoint(response.as_bytes(), &nonce, checkpoint_received_wall)
            .map_err(map_checkpoint_error)?;

        // A valid checkpoint advances the high-water fence even if the
        // subsequent catalog snapshot is malformed.  Persist it before the
        // untrusted record bytes are read so a restart cannot replay an
        // already accepted checkpoint.
        let checkpoint_version_state = candidate_verifier.version_state();
        self.persist_if_changed(notes, checkpoint_version_state)
            .await?;

        let records = self.read_memberships().await?;
        // Record and key windows are evaluated at the instant the records
        // were read, not at checkpoint receipt. A same-key re-sign published
        // between the two carries a signing instant later than checkpoint
        // receipt; the verifier accepts it (it is inside the clock-skew
        // allowance) and retains it as the node's highest version, so judging
        // its key window at the earlier instant found no active local key,
        // reported `PeerRejected`, and revoked every admission (M7-C170).
        // Nothing is widened: the read instant is the moment this relay
        // actually holds the evidence, and every check stays strict at it.
        let records_received_wall = Utc::now();
        let records_received_mono = Instant::now();
        let checkpoint_minimums = &checkpoint.checkpoint().minimum_versions;
        let freshness_floor = records_received_wall
            - chrono::Duration::from_std(self.config.max_clock_skew)
                .unwrap_or(chrono::Duration::zero());
        // Whether any record for a node the checkpoint names, at or above its
        // minimum, is still inside its signed lifetime (M7-C186). Computed
        // over every record, before and independently of verification (which
        // stops at the first failure), from each record's *claimed* node,
        // version and expiry: it only decides whether this pass counts
        // toward a surrender, never what is trusted.
        let fresh_named_record = records.iter().any(|catalog_record| {
            serde_json::from_slice::<tunnel_cluster::membership::SignedMembershipRecord>(
                &catalog_record.bytes,
            )
            .is_ok_and(|signed| {
                checkpoint_minimums
                    .get(&signed.node_id)
                    .is_some_and(|&minimum| signed.record_version >= minimum)
                    && signed.expires_at >= freshness_floor
            })
        });
        let record_result = (|| {
            if records.len() > MAX_MEMBERSHIP_RECORDS {
                return Err(MembershipRuntimeError::Source(
                    MembershipSourceError::TooManyRecords,
                ));
            }
            let mut seen_nodes = BTreeSet::new();
            for catalog_record in records {
                if catalog_record.bytes.is_empty()
                    || catalog_record.bytes.len() > MAX_CHECKPOINT_BYTES
                    || catalog_record.version == 0
                {
                    return Err(MembershipRuntimeError::Source(
                        MembershipSourceError::InvalidRecordEnvelope,
                    ));
                }
                let signed: tunnel_cluster::membership::SignedMembershipRecord =
                    serde_json::from_slice(&catalog_record.bytes).map_err(|_| {
                        MembershipRuntimeError::Source(MembershipSourceError::InvalidRecordEnvelope)
                    })?;
                if signed.record_version != catalog_record.version
                    || !seen_nodes.insert(signed.node_id.clone())
                {
                    return Err(MembershipRuntimeError::Source(
                        MembershipSourceError::InvalidRecordEnvelope,
                    ));
                }
                // M7-C185: the catalog never deletes a removed node's record,
                // so a record the checkpoint does not ask for must not fail
                // every relay's pass. Selected by the record's claimed node
                // and version *before* verification -- the shape check runs
                // first inside `verify_membership`, so a removed record that
                // has also expired would otherwise fail as a window error.
                // A record for a node the checkpoint omits is skipped; a
                // record below its node's minimum is absent for that node
                // only (for this relay's own node that is M7-C182 case (b)).
                // Skipped records are never signature-checked. That grants
                // nothing: a skipped record is never retained, bound or
                // routed to. Everything else stays fatal: a bad signature,
                // non-canonical encoding, a rollback, an equal-version
                // conflict, and any unexpired record at or above its minimum
                // that fails any check (expired peer records: M7-C187 below).
                let Some(&minimum) = checkpoint_minimums.get(&signed.node_id) else {
                    continue;
                };
                if signed.record_version < minimum {
                    continue;
                }
                // M7-C187: another node's record past its signed lifetime
                // plus the accepted skew -- exactly the instant verification
                // would report `Expired` -- is absent for that node only, so
                // one lapsed record costs that node its route instead of
                // failing every relay's pass. Selected from the claimed
                // expiry before verification, like M7-C185, and never
                // signature-checked: it grants nothing, because routing and
                // peer binding re-check the retained record's own window
                // and an unverified record is never retained. This relay's
                // own expired record is still verified and stays fatal, and
                // every unexpired record still fails the pass on any check.
                //
                // One carve-out keeps "absent" from granting anything: a
                // lapsed record at a version above one this relay retains
                // verified and still inside its window (plus skew) is not
                // skipped. Skipping it would leave that older record
                // routable, although the publisher has superseded it -- an
                // already-expired revision is how a publisher withdraws a
                // node's live record -- so it stays fatal as before. A
                // stuck publisher never reaches this: its node's last record
                // is the one retained, and any older one lapsed first.
                if signed.node_id != self.config.node_id
                    && signed.expires_at < freshness_floor
                    && !candidate_verifier
                        .retained_membership(&signed.node_id)
                        .is_some_and(|retained| {
                            retained.record().record_version < signed.record_version
                                && retained.record().expires_at >= freshness_floor
                        })
                {
                    continue;
                }
                candidate_verifier
                    .verify_membership(&catalog_record.bytes, records_received_wall)
                    .map_err(MembershipRuntimeError::Membership)?;
            }
            Ok::<_, MembershipRuntimeError>(())
        })();
        // A publisher outage signature: the checkpoint is fresh but no node
        // it names has a record still inside its lifetime (M7-C186).
        if !fresh_named_record {
            notes.publisher_outage = true;
        }
        let checkpoint_expiry = checkpoint.checkpoint().expires_at;
        let verified_checkpoint = VerifiedCheckpoint {
            version: checkpoint.checkpoint().checkpoint_version,
            expires_at: checkpoint_expiry,
            verified_at: checkpoint_received_wall,
        };
        if let Err(error) = record_result {
            // Persist partially accepted record fences before installing the
            // failed candidate as unready. This also covers a valid
            // checkpoint followed by malformed catalog input.
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::MembershipRejected,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                error,
            ));
        }

        let Some(local_minimum_version) = checkpoint
            .checkpoint()
            .minimum_versions
            .get(&self.config.node_id)
            .copied()
        else {
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            // A fresh signed checkpoint that does not name this node, and no
            // record for it in the catalog (one would have failed
            // verification as `NodeNotInCheckpoint`): a signed removal
            // (M7-C182, case (a)).
            notes.local_gap = Some(LocalMembershipGap::NodeOmitted);
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::MissingLocalMembership,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                MembershipRuntimeError::NotReady,
            ));
        };
        let local_membership = candidate_verifier
            .retained_membership(&self.config.node_id)
            .filter(|membership| membership.record().record_version >= local_minimum_version)
            .cloned();
        let Some(local_membership) = local_membership else {
            // Every record in the candidate verified; what is missing is a
            // usable record for *this* node at or above the checkpoint's
            // minimum version. That is `MissingLocalMembership`, the same
            // condition as a checkpoint that does not name this node, and
            // deliberately not `MembershipRejected`, which means a record
            // failed verification. (M7-C86 would retain peer pins for this
            // local condition; that retention is held, so it withdraws them
            // like every other unready reason today.)
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            // The node is named, but the catalog holds no record for it and
            // any record retained from an earlier pass is below the minimum:
            // what a publish race produces, or a publisher that stopped
            // writing this node (M7-C182, case (b)). A record that *is* in
            // the catalog below the minimum fails verification above and is
            // `MembershipRejected`, which only M7-C184 bounds.
            notes.local_gap = Some(LocalMembershipGap::BelowMinimum);
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::MissingLocalMembership,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                MembershipRuntimeError::PeerRejected,
            ));
        };

        // Select the key for this relay's observed certificate before applying
        // the signed time window.  `active_key` intentionally returns the
        // latest valid key for peer callers, but that selection is unsafe for
        // local readiness during an overlap: an unrelated newer key must not
        // replace the identity proof for this process.  A known, non-revoked
        // local key that has expired is an expiry boundary; a missing,
        // revoked, or not-yet-active local pin remains a membership rejection.
        // The digest currently served: the owning task never switches the
        // identity while a pass is in flight, so a concurrent identity switch
        // is either wholly before or wholly after this pass.
        let local_serving_spki = self.local_serving_spki();
        let local_spki = local_serving_spki.as_deref();
        let local_key = local_spki.and_then(|spki| {
            local_membership.keys().iter().find(|key| {
                // M7-C171, option (a): a `not_before` up to the accepted
                // clock skew ahead of this relay's clock is active, as the
                // verifier already accepted the record itself; expiry stays
                // strict.
                !key.revoked
                    && key.spki_sha256 == spki
                    && local_membership.key_window_open(key, records_received_wall)
            })
        });
        let Some(local_key) = local_key else {
            let local_key_has_expired_pin = local_spki.is_some_and(|spki| {
                local_membership.keys().iter().any(|key| {
                    !key.revoked
                        && key.spki_sha256 == spki
                        && key.expires_at < records_received_wall
                })
            });
            let (reason, error, invalidation_reason) = if local_key_has_expired_pin {
                (
                    MembershipUnreadyReason::CheckpointExpired,
                    MembershipRuntimeError::CheckpointExpired,
                    PeerInvalidationReason::TrustExpired,
                )
            } else {
                // This relay's own certificate is not an approved key of its
                // own record: a statement about this relay's right to serve,
                // not about the peer keys it verified. Readiness, ownership
                // and admission still fail closed. (M7-C86 would retain the
                // peer pin set here; that retention is held, so the set is
                // withdrawn today.) The *expired* local pin above stays
                // `CheckpointExpired`.
                (
                    MembershipUnreadyReason::MissingLocalKey,
                    MembershipRuntimeError::PeerRejected,
                    PeerInvalidationReason::MembershipRevoked,
                )
            };
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason,
                    checkpoint: verified_checkpoint,
                    invalidation_reason,
                }),
                error,
            ));
        };

        let mut trust_wall_expiry = checkpoint_expiry.min(local_membership.record().expires_at);
        if local_key.expires_at < trust_wall_expiry {
            trust_wall_expiry = local_key.expires_at;
        }
        let trust_deadline = monotonic_deadline(
            request_started_wall,
            request_started_mono,
            trust_wall_expiry,
        );
        if trust_deadline <= records_received_mono || local_key.expires_at <= records_received_wall
        {
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::CheckpointExpired,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::TrustExpired,
                }),
                MembershipRuntimeError::CheckpointExpired,
            ));
        }

        let version_state = candidate_verifier.version_state();

        // Verification advances the candidate fences before readiness is
        // exposed. Persist that exact high-water state first; the owning task
        // keeps answering reads and admissions from the previous verified
        // state meanwhile. Existing bindings remain usable until this durable
        // candidate is swapped.
        self.persist_if_changed(notes, version_state).await?;
        if crate::relay_beacon::ROLLING_UPDATE
            && let Some(store) = self.version_store.as_ref()
        {
            store.save_record_digests(candidate_verifier.record_digests());
        }
        Ok(PassConclusion::Ready(Box::new(ReadyInstall {
            verifier: candidate_verifier,
            checkpoint: verified_checkpoint,
            trust: TrustWindow {
                expires_at: trust_wall_expiry,
                deadline: trust_deadline,
            },
            records_received_wall,
            records_received_mono,
        })))
    }

    async fn fetch_checkpoint(
        &self,
        request: CheckpointRequest,
    ) -> Result<CheckpointResponse, MembershipRuntimeError> {
        request
            .validate()
            .map_err(MembershipRuntimeError::Authority)?;
        tokio::select! {
            _ = self.cancellation.cancelled() => Err(MembershipRuntimeError::Cancelled),
            response = tokio::time::timeout(
                self.config.checkpoint_timeout,
                self.authority.fetch_checkpoint(request),
            ) => match response {
                Ok(Ok(response)) => Ok(response),
                Ok(Err(error)) => Err(MembershipRuntimeError::Authority(error)),
                Err(_) => Err(MembershipRuntimeError::Authority(
                    CheckpointAuthorityError::DeadlineExceeded,
                )),
            },
        }
    }

    async fn read_memberships(
        &self,
    ) -> Result<Vec<CatalogMembershipRecord>, MembershipRuntimeError> {
        tokio::select! {
            _ = self.cancellation.cancelled() => Err(MembershipRuntimeError::Cancelled),
            records = tokio::time::timeout(
                self.config.checkpoint_timeout,
                self.catalog.read_signed_memberships(),
            ) => match records {
                Ok(Ok(records)) => Ok(records),
                Ok(Err(error)) => Err(MembershipRuntimeError::Source(error)),
                Err(_) => Err(MembershipRuntimeError::Source(MembershipSourceError::Catalog)),
            },
        }
    }

    async fn persist_version_state(
        &self,
        version_state: MembershipVersionState,
    ) -> Result<(), MembershipRuntimeError> {
        let Some(store) = self.version_store.as_ref().cloned() else {
            return Ok(());
        };
        Self::save_with_deadline(move |timing| store.save_with_timing(&version_state, timing)).await
    }

    pub(super) async fn save_with_deadline(
        save: impl FnOnce(&mut SaveTiming) -> Result<(), MembershipVersionStateStoreError>
        + Send
        + 'static,
    ) -> Result<(), MembershipRuntimeError> {
        let submitted_at = Instant::now();
        let mut task = tokio::task::spawn_blocking(move || {
            let spawn_to_start_ms = elapsed_ms(submitted_at);
            let mut timing = SaveTiming::default();
            let result = save(&mut timing);
            (result, spawn_to_start_ms, timing)
        });
        match tokio::time::timeout(MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT, &mut task).await {
            Ok(Ok((result, _, _))) => result.map_err(MembershipRuntimeError::Persistence),
            Ok(Err(_)) => Err(MembershipRuntimeError::Persistence(
                MembershipVersionStateStoreError::Io,
            )),
            Err(_) => {
                // Dropping a JoinHandle does not cancel a blocking task.  Join
                // it before this pass concludes so a late write can never
                // race a subsequent pass that might publish Ready.
                match task.await {
                    Ok((result, spawn_to_start_ms, timing)) => {
                        let outcome = if result.is_ok() { "ok" } else { "error" };
                        tracing::warn!(
                            phase = "membership_version_state_save",
                            outcome,
                            elapsed_ms = elapsed_ms(submitted_at),
                            spawn_to_start_ms,
                            writer_queue_ms = timing.writer_queue_ms,
                            read_ms = timing.read_ms,
                            file_write_ms = timing.file_write_ms,
                            file_sync_ms = timing.file_sync_ms,
                            rename_ms = timing.rename_ms,
                            parent_sync_ms = timing.parent_sync_ms,
                            completion_scheduling_ms = timing.completion_scheduling_ms(),
                            "membership version-state save exceeded its timeout"
                        );
                    }
                    Err(_) => tracing::warn!(
                        phase = "membership_version_state_save",
                        outcome = "join_failed",
                        elapsed_ms = elapsed_ms(submitted_at),
                        "membership version-state task failed after timeout"
                    ),
                }
                Err(MembershipRuntimeError::PersistenceTimeout)
            }
        }
    }

    /// Write `version_state` to the durable store unless it is what the store
    /// already holds.  A failure ends the pass with a persistence error,
    /// which the owning task installs as `PersistenceUnavailable` and as the
    /// invalidation of every admission when the pass returns -- there is no
    /// await between the failure and that return.
    async fn persist_if_changed(
        &self,
        notes: &mut PassNotes,
        version_state: MembershipVersionState,
    ) -> Result<(), MembershipRuntimeError> {
        if self.version_store.is_none() {
            return Ok(());
        }
        if notes.last_persisted.as_ref() == Some(&version_state) {
            return Ok(());
        }
        self.persist_version_state(version_state.clone()).await?;
        notes.last_persisted = Some(version_state);
        Ok(())
    }
}

type BoxedStage<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// The stage the pass in flight has reached.
pub(super) enum PassStage {
    Fetching(BoxedStage<FetchStageOutput>),
    Verifying(BoxedStage<PassOutput>),
}

/// The fetch stage hands the shared half it holds on to the next stage, so
/// a pass in flight holds it without a gap.
type FetchStageOutput = (
    Arc<Shared>,
    Result<FetchedCheckpoint, MembershipRuntimeError>,
);

/// What a completed stage hands back to the owning task.
enum StageOutput {
    Fetched(
        Arc<Shared>,
        Result<FetchedCheckpoint, MembershipRuntimeError>,
    ),
    Concluded(PassOutput),
}

/// The one reconciliation pass in flight and the caller waiting for it.
pub(super) struct InFlightPass {
    pub(super) stage: PassStage,
    pub(super) reply: ReconcileReply,
}

/// Drive the pass in flight to the end of its current stage.  Pending for
/// ever while there is none.
async fn drive_pass(pass: &mut Option<InFlightPass>) -> StageOutput {
    match pass.as_mut().map(|pass| &mut pass.stage) {
        Some(PassStage::Fetching(stage)) => {
            let (shared, fetched) = stage.as_mut().await;
            StageOutput::Fetched(shared, fetched)
        }
        Some(PassStage::Verifying(stage)) => StageOutput::Concluded(stage.as_mut().await),
        None => std::future::pending().await,
    }
}

/// The task that owns the membership state.
///
/// It holds at most one reconciliation pass, as a child future it polls
/// between commands, so admissions and the other state commands are answered
/// while a pass waits on the authority, the catalog or the durable store.
/// A pass changes no state until it concludes; reconcile and identity-switch
/// requests that arrive meanwhile wait, in order, for it to conclude.
///
/// The task holds the shared half weakly, so dropping the last runtime
/// handle releases the durable version store at once, as it always has,
/// rather than when this task is next polled.  Only a pass in flight holds
/// it strongly, until it concludes.
pub(super) struct MembershipOwner {
    shared: Weak<Shared>,
    expiry_observed: Arc<Notify>,
    pub(super) state: RuntimeState,
    pub(super) pass: Option<InFlightPass>,
    gated: VecDeque<GatedCommand>,
    /// Set by `Cancel` and never cleared.  A pass that concludes afterwards
    /// installs `Cancelled`, whatever it concluded, and no later pass starts.
    cancelled: bool,
    /// What every publication says of this task; leaves `Live` only in
    /// `Drop`.
    pub(super) liveness: MembershipOwnerState,
}

impl MembershipOwner {
    pub(super) fn new(shared: &Arc<Shared>) -> Self {
        let initial = Arc::clone(&shared.published.borrow());
        let state = RuntimeState {
            boot_bound: shared.leases.is_some(),
            verifier: Arc::clone(&initial.verifier),
            readiness: initial.readiness.clone(),
            generation: initial.generation,
            evidence: initial.evidence,
            active_peers: BTreeMap::new(),
            callback: None,
            last_persisted_version_state: shared.persisted_at_start.clone(),
            own_key_missing_passes: initial.own_key_missing_passes,
            node_omitted_passes: initial.node_omitted_passes,
            below_minimum_since: initial.below_minimum_since,
            below_minimum_persisted: initial.below_minimum_persisted,
            prolonged_unready: initial.prolonged_unready,
            last_counted_unready_pass: initial.last_counted_unready_pass,
            surrender_bounds: initial.surrender_bounds,
        };
        Self {
            shared: Arc::downgrade(shared),
            expiry_observed: Arc::clone(&shared.expiry_observed),
            state,
            pass: None,
            gated: VecDeque::new(),
            cancelled: false,
            liveness: MembershipOwnerState::Live,
        }
    }

    pub(super) async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut open = true;
        // After the last handle is gone a pass still in flight is driven to
        // its conclusion, so a durable write it started is joined.
        while open || self.pass.is_some() {
            tokio::select! {
                command = commands.recv(), if open && self.gated.len() < MAX_GATED_COMMANDS => {
                    match command {
                        Some(command) => self.on_command(command),
                        None => open = false,
                    }
                }
                output = drive_pass(&mut self.pass), if self.pass.is_some() => {
                    self.on_stage(output);
                }
                () = self.expiry_observed.notified() => self.expire(),
            }
        }
    }

    /// Publish the state as it is now.  Every command is answered after this.
    pub(super) fn publish(&self) {
        self.publish_at_boundary(|| (Utc::now(), Instant::now()));
    }

    pub(super) fn publish_at_boundary(&self, mut clock: impl FnMut() -> (DateTime<Utc>, Instant)) {
        // With no runtime handle left there is no reader to publish to.
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let next = Arc::new(self.state.published(self.liveness));
        let Some(readiness) = shared.settling.get().and_then(Weak::upgrade) else {
            shared.published.send_replace(next);
            return;
        };

        // This owner is the only publisher. Check the signed route sets
        // outside the watch lock, including an unready publication that
        // leaves all active admissions intact. Retain the old directory
        // until after the write to avoid dropping it under that lock.
        let current = Arc::clone(&shared.published.borrow());
        let mut at = Utc::now();
        let mut monotonic_at = Instant::now();
        let local = &shared.config.node_id;
        loop {
            let mut change = None;
            let continuous =
                current.permits_settling(&readiness, local, at, monotonic_at, &mut change)
                    && next.permits_settling(&readiness, local, at, monotonic_at, &mut change);
            if shared.published.send_if_modified(|published| {
                let (now, monotonic_now) = clock();
                let expired = |state: &PublishedState| {
                    trust_window_expired(state.evidence, &state.verifier, now, monotonic_now)
                };
                if !continuous || expired(published) || expired(&next) {
                    readiness.interrupt_settling();
                } else if let Some(boundary) = change
                    && boundary <= now
                {
                    // No watch update yet. Check the exact key boundary
                    // outside the lock, including tolerance and overlapping
                    // pins. Each retry advances past a distinct timestamp
                    // of the two fixed, bounded signed directories.
                    at = boundary;
                    monotonic_at = monotonic_now;
                    return false;
                }
                *published = Arc::clone(&next);
                true
            }) {
                break;
            }
        }
    }

    pub(super) fn on_command(&mut self, command: Command) {
        match command {
            Command::Reconcile { reply } => self.gate(GatedCommand::Reconcile { reply }),
            Command::SwitchLocalServingSpki {
                spki,
                install,
                reply,
            } => self.gate(GatedCommand::SwitchLocalServingSpki {
                spki,
                install,
                reply,
            }),
            Command::AdmitPeer { identity, reply } => {
                let (result, invalidations) =
                    self.state.admit_peer(identity, Utc::now(), Instant::now());
                // A stream of a peer that is already admitted changes nothing
                // that is published.  Publishing it anyway copied every node's
                // fence and woke the peer refresh loop for each request.
                if !invalidations.is_empty() || !matches!(result, Ok((_, Admitted::Again))) {
                    self.publish();
                }
                let result = result.map(|(admission, _)| admission);
                dispatch_invalidations(invalidations);
                let _ = reply.send(result);
            }
            Command::RemovePeer { identity, reply } => {
                if let Some(peer) = self.state.active_peers.remove(&identity) {
                    peer.admission.invalidation.close();
                }
                self.publish();
                let _ = reply.send(());
            }
            Command::SetInvalidationCallback { callback, reply } => {
                self.state.callback = callback;
                let _ = reply.send(());
            }
            Command::RestoreVersionState {
                version_state,
                reply,
            } => self.gate(GatedCommand::RestoreVersionState {
                version_state,
                reply,
            }),
            Command::SetSurrenderBounds { bounds, reply } => {
                self.state.surrender_bounds = bounds;
                self.publish();
                let _ = reply.send(());
            }
            Command::Cancel { reply } => {
                if let Some(shared) = self.shared.upgrade()
                    && let Some(leases) = &shared.leases
                {
                    leases.withdraw();
                }
                self.cancelled = true;
                self.state.readiness =
                    MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled);
                let invalidations = self
                    .state
                    .invalidate_active(Utc::now(), PeerInvalidationReason::RuntimeCancelled);
                self.publish();
                dispatch_invalidations(invalidations);
                let _ = reply.send(());
            }
        }
    }

    /// Apply the expiry a reader observed: the same transition the reader
    /// already answered from, made in the owned state, then its
    /// invalidations.
    pub(super) fn expire(&mut self) {
        let invalidations = self.state.expire_if_needed(Utc::now(), Instant::now());
        self.publish();
        dispatch_invalidations(invalidations);
    }

    /// Run a command that must not overlap a pass now, or hold it behind the
    /// pass in flight and whatever is already waiting.
    fn gate(&mut self, command: GatedCommand) {
        if self.pass.is_some() || !self.gated.is_empty() {
            self.gated.push_back(command);
        } else {
            self.run_gated(command);
        }
    }

    fn run_gated(&mut self, command: GatedCommand) {
        match command {
            GatedCommand::RestoreVersionState {
                version_state,
                reply,
            } => {
                let result = Arc::make_mut(&mut self.state.verifier)
                    .restore_version_state(version_state)
                    .map_err(MembershipRuntimeError::Membership);
                self.publish();
                let _ = reply.send(result);
            }
            GatedCommand::Reconcile { reply } if self.cancelled => {
                // Cancellation is final: no pass starts after it.
                let _ = reply.send(Err(MembershipRuntimeError::Cancelled));
            }
            GatedCommand::Reconcile { reply } => {
                // With no runtime handle left nobody waits for a pass; the
                // dropped reply reads as cancelled.
                if let Some(shared) = self.shared.upgrade() {
                    self.pass = Some(InFlightPass {
                        stage: PassStage::Fetching(Box::pin(shared.fetch_stage())),
                        reply,
                    });
                }
            }
            GatedCommand::SwitchLocalServingSpki {
                spki,
                install,
                reply,
            } => {
                let _ = reply.send(self.switch_local_serving_spki(spki, install));
            }
        }
    }

    pub(super) fn switch_local_serving_spki(
        &mut self,
        spki: String,
        install: InstallIdentity,
    ) -> SwitchAnswer {
        let Some(shared) = self.shared.upgrade() else {
            return SwitchAnswer::NotApproved(LocalKeyApproval::NotReady);
        };
        // Apply trust expiry before the readiness is read.  The sweep
        // otherwise runs only when a reader has observed the expiry, so a
        // `Ready` whose window had passed could still be latched here and
        // approve the switch; the approval's own checks are on the wall
        // clock alone and do not see a passed monotonic deadline (M6-C276).
        // Expiry only ever withdraws: it cannot make this check pass.
        self.expire();
        let approval = local_key_approval_at(
            &self.state.readiness,
            &self.state.verifier,
            &shared.config.node_id,
            &spki,
            Utc::now(),
        );
        if !approval.is_approved() {
            return SwitchAnswer::NotApproved(approval);
        }
        if !install() {
            return SwitchAnswer::InstallFailed;
        }
        shared.local_serving_spki.send_replace(Some(spki));
        // The own-key passes counted so far judged the key served until now;
        // they are no evidence about the one served from here on (M8-C65).
        // No pass is in flight, so none is counted half-way through. A fresh
        // pass is requested so readiness follows the switch without waiting
        // for the periodic interval.
        self.state.own_key_missing_passes = 0;
        self.publish();
        shared.wake.notify_one();
        SwitchAnswer::Installed
    }

    fn on_stage(&mut self, output: StageOutput) {
        match output {
            StageOutput::Fetched(shared, Ok(fetched)) => match self.candidate_verifier() {
                Ok(candidate) => {
                    let last_persisted = self.state.last_persisted_version_state.clone();
                    if let Some(pass) = self.pass.as_mut() {
                        pass.stage = PassStage::Verifying(Box::pin(shared.verify_stage(
                            fetched,
                            candidate,
                            last_persisted,
                        )));
                    }
                }
                // The durable fences could not be applied to the candidate:
                // nothing is verified below them, so the pass fails closed.
                Err(error) => self.fail_pass(MembershipRuntimeError::Membership(error)),
            },
            StageOutput::Fetched(_, Err(error)) => self.fail_pass(error),
            StageOutput::Concluded(output) => self.conclude_pass(output),
        }
    }

    /// The verifier a pass verifies against: a copy of the live verifier as
    /// it is when the checkpoint arrives, with every fence raised to what the
    /// durable store already holds.
    ///
    /// The two differ after a pass that wrote a fence and then failed before
    /// it had a candidate to install -- a catalog read failure or a later
    /// failed write, after the checkpoint fence was persisted (M6-C276).
    /// That pass's verifier is dropped, and the live one keeps the evidence
    /// its admissions rest on, so it is not replaced.  Verifying the next
    /// pass against it alone would accept a checkpoint or record at or below
    /// a version the store has already fenced -- which a restarted process,
    /// starting from the store, refuses -- and report a lower one as a failed
    /// write.  Raising a fence here never lowers one and accepts no bytes.
    pub(super) fn candidate_verifier(&self) -> Result<MembershipVerifier, MembershipError> {
        if let Some(shared) = self.shared.upgrade()
            && let Some(leases) = &shared.leases
        {
            return leases.candidate(&self.state.verifier);
        }
        let mut candidate = MembershipVerifier::clone(&self.state.verifier);
        if let Some(persisted) = self.state.last_persisted_version_state.clone() {
            candidate.restore_version_state(persisted)?;
        }
        Ok(candidate)
    }

    /// Conclude the pass in flight as failed before it had a candidate.
    fn fail_pass(&mut self, error: MembershipRuntimeError) {
        self.conclude_pass(PassOutput {
            conclusion: PassConclusion::Failed(error),
            notes: PassNotes {
                last_persisted: self.state.last_persisted_version_state.clone(),
                local_gap: None,
                publisher_outage: false,
            },
        });
    }

    /// Install what the pass concluded, count it, publish, dispatch its
    /// invalidations, answer its caller, and start whatever waited for it.
    pub(super) fn conclude_pass(&mut self, output: PassOutput) {
        let PassOutput {
            mut conclusion,
            notes,
        } = output;
        let shared = self.shared.upgrade();
        let leases = shared.as_ref().and_then(|shared| shared.leases.as_ref());
        if !self.cancelled
            && let PassConclusion::Ready(install) = &conclusion
            && let Some(leases) = leases
            && let Err(error) = leases.install_pins(&install.verifier)
        {
            conclusion = PassConclusion::Failed(error.into());
        }
        self.state.last_persisted_version_state = notes.last_persisted;
        let mut invalidations = Vec::new();
        let result = match conclusion {
            // Cancelled while this pass was in flight: it installs
            // `Cancelled` (through `mark_error` below), never the readiness
            // it concluded.  Its verifier is kept, because the pass has
            // already written that verifier's fences to the durable store
            // and the in-memory fences must not read lower than those.
            PassConclusion::Unready(install, _) if self.cancelled => {
                self.state.verifier = Arc::new(install.verifier);
                Err(MembershipRuntimeError::Cancelled)
            }
            PassConclusion::Ready(install) if self.cancelled => {
                self.state.verifier = Arc::new(install.verifier);
                Err(MembershipRuntimeError::Cancelled)
            }
            PassConclusion::Failed(_) if self.cancelled => Err(MembershipRuntimeError::Cancelled),
            PassConclusion::Failed(error) => Err(error),
            PassConclusion::Unready(install, error) => {
                invalidations.extend(self.state.install_unready(*install));
                Err(error)
            }
            PassConclusion::Ready(install) => {
                let (snapshot, revalidated) = self.state.install_ready(*install);
                invalidations.extend(revalidated);
                Ok(snapshot)
            }
        };
        if let Err(error) = &result {
            if let Some(leases) = leases {
                leases.withdraw();
            }
            invalidations.extend(self.state.mark_error(error));
        }
        // Passes are counted in the order they completed, each as one step
        // with the readiness it installed.
        self.state.count_own_key_missing_pass(&result);
        self.state.count_surrender_evidence(
            &result,
            notes.local_gap,
            notes.publisher_outage,
            Instant::now(),
        );
        self.publish();
        dispatch_invalidations(invalidations);
        if let Some(pass) = self.pass.take() {
            let _ = pass.reply.send(result);
        }
        while self.pass.is_none() {
            let Some(command) = self.gated.pop_front() else {
                break;
            };
            self.run_gated(command);
        }
    }
}

impl Drop for MembershipOwner {
    /// However the owning task ends, the last state it publishes fails
    /// closed: `Unready(Cancelled)`, no admission, every active admission's
    /// edge cancelled, and an owner state other than `Live`.  Nothing can
    /// change the published state afterwards, so a `Ready` left behind would
    /// stay `Ready` with nobody to expire or revoke it.
    ///
    /// The task ends in three ways: its last runtime handle was dropped
    /// (nobody is left to read the publication, the edges are still
    /// cancelled); its Tokio runtime shut down under a live handle
    /// (`Stopped`); or it panicked, which only an invalidation callback can
    /// make it do (`Failed`).  Callbacks are not run from here: one may be
    /// the panic being unwound.
    fn drop(&mut self) {
        self.liveness = if std::thread::panicking() {
            MembershipOwnerState::Failed
        } else {
            MembershipOwnerState::Stopped
        };
        self.cancelled = true;
        self.state.readiness = MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled);
        let invalidations = self
            .state
            .invalidate_active(Utc::now(), PeerInvalidationReason::RuntimeCancelled);
        let revoked = invalidations.len();
        self.publish();
        for invalidation in invalidations {
            invalidation.edge.invalidate(invalidation.reason);
        }
        // Dropped once, so logged once.
        if self.liveness == MembershipOwnerState::Failed {
            tracing::error!(
                revoked_admissions = revoked,
                "membership owner task panicked; the runtime is unready and \
                 refuses every admission until the process restarts"
            );
        }
    }
}

/// Cancel every admission first, then tell the callbacks.  A callback that
/// panics takes the owning task down with it; by then no admission in this
/// batch is still live, and the task's `Drop` revokes the rest.
pub(super) fn dispatch_invalidations(invalidations: Vec<Invalidation>) {
    for invalidation in &invalidations {
        invalidation.edge.invalidate(invalidation.reason);
    }
    for invalidation in invalidations {
        if let Some(callback) = invalidation.callback {
            callback(invalidation.identity, invalidation.reason);
        }
    }
}

pub(super) struct Invalidation {
    pub(super) identity: PeerIdentity,
    pub(super) edge: AdmissionEdge,
    pub(super) callback: Option<PeerInvalidationCallback>,
    pub(super) reason: PeerInvalidationReason,
}
