//! The control and data carriers can arrive in either order. The session
//! actor owns offers, early input and pending authorization replies. Only a
//! matching live OPEN can move them into normal stream processing.

use super::*;

// Both clocks start at issuance. The owner has a shorter selection window.
pub(super) const HTTP_OPEN_ANCHOR_LIFETIME: Duration = tunnel_protocol::http_open::MAX_LIFETIME;
const HTTP_OPEN_MAX_ANCHORS: usize = tunnel_protocol::http_open::SLOTS as usize;

impl M2Actor {
    pub(super) fn http_open_profile(&self) -> tunnel_protocol::http_open::Profile {
        if self.http_open_uploads {
            tunnel_protocol::http_open::Profile::Small256Uploads
        } else {
            self.http_open_256_enabled.into()
        }
    }

    fn expected_http_grant_fields(&self, open: &Open) -> (String, u64) {
        (
            open.metadata
                .get("permission_digest")
                .cloned()
                .unwrap_or_else(|| "m2-echo".to_owned()),
            open.metadata
                .get("grant_revision")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0),
        )
    }

    pub(super) fn pending_http_confirmation_is_valid(
        &self,
        pending: &PendingOpen,
        confirmed: &AuthorizationConfirmed,
        now: Instant,
        wall_now: SystemTime,
    ) -> bool {
        let Some(http_open) = pending.http_open.as_ref() else {
            return false;
        };
        let (permission_digest, grant_revision) = self.expected_http_grant_fields(&pending.open);
        confirmed.reply_to == http_open.anchor_id
            && http_open.generation == self.active.key.generation
            && confirmed.challenge_id == pending.open.message_id
            && confirmed.nonce
                == tunnel_protocol::http_open::nonce(
                    &pending.open,
                    &self.owner_id,
                    http_open.generation,
                )
            && confirmed.permission_digest == permission_digest
            && confirmed.grant_revision == grant_revision
            && (1..=5_000).contains(&confirmed.remaining_ms)
            && confirmed.remaining_ms <= self.config.limits.grant_timeout_ms
            && !http_open.auth_deadline.expired_at(now, wall_now)
            && !pending.operation_deadline.expired_at(now, wall_now)
    }

    pub(super) fn pending_http_invalidation_is_valid(
        &self,
        pending: &PendingOpen,
        invalidated: &AuthorizationInvalidated,
    ) -> bool {
        let Some(_) = pending.http_open.as_ref() else {
            return false;
        };
        let (_, grant_revision) = self.expected_http_grant_fields(&pending.open);
        invalidated.challenge_id == pending.open.message_id
            && invalidated.grant_revision == grant_revision
    }

    pub(super) fn hold_pending_http_authorization(
        &mut self,
        stream_id: u64,
        answer: PendingHttpAuthorization,
    ) -> Result<(), ClientError> {
        if let Some(existing) = self.openings.pending_auth.get(&stream_id) {
            return if existing == &answer {
                Ok(())
            } else {
                Err(ClientError::Protocol(
                    "pending HTTP authorization answer changed".to_owned(),
                ))
            };
        }
        if self.openings.pending_auth.len() >= self.stream_limit().max(1) {
            return Err(ClientError::QueueLimit);
        }
        self.openings.pending_auth.insert(stream_id, answer);
        Ok(())
    }

    /// The first-flight profile is intentionally narrower than the general
    /// HTTP export.  The relay's local proxy route supplies the typed
    /// body-length metadata; method and end-stream are validated again by the
    /// HTTP bridge from the actual request records, never by caller metadata.
    pub(super) fn http_open_eligible(&self, open: &Open) -> bool {
        if open.operation != HTTP_FORWARD_OPERATION || !self.is_registered_http_open(open) {
            return false;
        }
        let Some(export) = self.config.services.get(&open.service_id) else {
            return false;
        };
        // HTTP framing is also used by typed adapters. A proxy hint must
        // never enable this path on an MCP, ACP or computer-control export.
        if export.http_open_eligibility == crate::HttpOpenEligibility::Disabled {
            return false;
        }
        use tunnel_protocol::http_open::InitialRequest;
        match InitialRequest::from_open(open, self.http_open_profile()) {
            Some(InitialRequest::BodylessRead) => true,
            Some(InitialRequest::FixedPost(_)) => {
                export.http_open_eligibility == crate::HttpOpenEligibility::FixedPostEnabled
            }
            // An upload streams under a live grant, exactly as it does
            // without an offer, so an in-process handler can also serve it.
            Some(InitialRequest::Upload { .. }) => true,
            None => false,
        }
    }

    pub(super) fn new_http_open_deadline(&self) -> Option<DualDeadline> {
        let lifetime = HTTP_OPEN_ANCHOR_LIFETIME
            .min(Duration::from_millis(self.config.limits.grant_timeout_ms));
        DualDeadline::new(Instant::now(), SystemTime::now(), lifetime)
    }

    /// Remove one early-data escrow and, when requested, make the refusal
    /// visible on the data carrier.  A held frame is never silently dropped:
    /// the owner sees a RESET before the bounded bytes are released.
    fn clear_http_open_escrow(
        &mut self,
        stream_id: u64,
        send_reset: bool,
    ) -> Result<(), ClientError> {
        let Some(escrow) = self.openings.escrow.remove(&stream_id) else {
            self.openings.ready.remove(&stream_id);
            return Ok(());
        };
        self.openings.escrow_bytes = self.openings.escrow_bytes.saturating_sub(escrow.bytes);
        self.openings.escrow_frames = self
            .openings
            .escrow_frames
            .saturating_sub(escrow.frames.len());
        self.openings.ready.remove(&stream_id);
        if send_reset {
            self.note_http_open_rejected(stream_id);
            if self.admission.writes_frozen() {
                self.defer_http_open_reset(stream_id, escrow.key)?;
            } else {
                match self.send_raw_reset(&escrow.key, stream_id, M2_RESET_PROTOCOL, 0) {
                    Ok(()) => {}
                    Err(ClientError::QueueLimit) => {
                        self.defer_http_open_reset(stream_id, escrow.key)?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    fn defer_http_open_reset(
        &mut self,
        stream_id: u64,
        key: CarrierKey,
    ) -> Result<(), ClientError> {
        if !self.openings.pending_resets.contains_key(&stream_id)
            && self.openings.pending_resets.len() >= self.stream_limit().max(1)
        {
            return Err(ClientError::QueueLimit);
        }
        self.openings
            .pending_resets
            .insert(stream_id, (key, M2_RESET_PROTOCOL, 0));
        Ok(())
    }

    pub(super) fn flush_http_open_pending_resets(&mut self) -> Result<(), ClientError> {
        if self.admission.writes_frozen() {
            return Ok(());
        }
        let pending = self
            .openings
            .pending_resets
            .iter()
            .map(|(&stream_id, (key, reason, ack))| (stream_id, key.clone(), *reason, *ack))
            .collect::<Vec<_>>();
        for (stream_id, key, reason, ack) in pending {
            let key = if self
                .carrier_for_key(&key)
                .is_some_and(|carrier| !carrier.tx.is_closed())
            {
                key
            } else if !is_recovery_placeholder(&self.active.key) {
                // A reset deferred at a freeze edge may outlive its original
                // carrier. Refuse on the current live carrier instead of
                // failing the entire session on a stale transport key.
                self.active.key.clone()
            } else {
                continue;
            };
            match self.send_raw_reset(&key, stream_id, reason, ack) {
                Ok(()) => {
                    self.openings.pending_resets.remove(&stream_id);
                }
                Err(ClientError::QueueLimit) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(super) fn reject_http_open_frame(
        &mut self,
        key: &CarrierKey,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        self.note_http_open_rejected(stream_id);
        if self.admission.writes_frozen() {
            self.defer_http_open_reset(stream_id, key.clone())?;
            Ok(())
        } else {
            match self.send_raw_reset(key, stream_id, M2_RESET_PROTOCOL, 0) {
                Ok(()) => Ok(()),
                Err(ClientError::QueueLimit) => self.defer_http_open_reset(stream_id, key.clone()),
                Err(error) => Err(error),
            }
        }
    }

    /// A stream ID is never reused on this session. Unknown early frames
    /// and new or queued OPENs must respect both the exact set and its
    /// compacted prefix. Admitted streams use only exact membership.
    pub(super) fn http_open_rejected(&self, stream_id: u64) -> bool {
        stream_id <= self.openings.rejected_through
            || self.openings.rejected_streams.contains(&stream_id)
    }

    pub(super) fn note_http_open_rejected(&mut self, stream_id: u64) {
        if !self.http_open_enabled {
            return;
        }
        self.openings.rejected_streams.insert(stream_id);
        // Keep a full offer range plus room for every retained stream.
        // With sparse refusals under pressure, conservatively close gaps
        // in the oldest unseen IDs. A high outlier cannot erase an earlier
        // refusal or invalidate an unrelated admitted stream.
        let limit = HTTP_OPEN_MAX_ANCHORS + retained_stream_limit(self.stream_limit());
        if self.openings.rejected_streams.len() > limit
            && let Some(oldest) = self
                .openings
                .rejected_streams
                .iter()
                .copied()
                .find(|id| !self.streams.contains_key(id))
        {
            self.openings.rejected_streams.remove(&oldest);
            self.openings.rejected_through = self.openings.rejected_through.max(oldest);
        }
    }

    pub(super) fn release_http_open_reserved_stream(&mut self, stream_id: u64) {
        let Some(anchor_id) = self.openings.reserved_streams.remove(&stream_id) else {
            return;
        };
        let mut remove_anchor_refs = false;
        if let Some(streams) = self.openings.anchor_streams.get_mut(&anchor_id) {
            streams.remove(&stream_id);
            remove_anchor_refs = streams.is_empty();
        }
        if remove_anchor_refs {
            self.openings.anchor_streams.remove(&anchor_id);
        }
    }

    pub(super) fn clear_http_open_stream(
        &mut self,
        stream_id: u64,
        send_reset: bool,
    ) -> Result<(), ClientError> {
        self.release_http_open_reserved_stream(stream_id);
        self.openings.pending_auth.remove(&stream_id);
        self.clear_http_open_escrow(stream_id, send_reset)?;
        Ok(())
    }

    fn remove_http_open_anchor(&mut self, anchor_id: &str) -> Option<HttpOpenAnchor> {
        let anchor = self.openings.anchors.remove(anchor_id)?;
        if let Some(ids) = self
            .openings
            .anchor_by_stream
            .get_mut(&anchor.issuing_stream_id)
        {
            ids.retain(|id| id != anchor_id);
            if ids.is_empty() {
                self.openings
                    .anchor_by_stream
                    .remove(&anchor.issuing_stream_id);
            }
        }
        if let Some(ids) = self
            .openings
            .anchor_expiry_mono
            .get_mut(&anchor.expires.monotonic)
        {
            ids.remove(anchor_id);
            if ids.is_empty() {
                self.openings
                    .anchor_expiry_mono
                    .remove(&anchor.expires.monotonic);
            }
        }
        if let Some(ids) = self
            .openings
            .anchor_expiry_wall
            .get_mut(&anchor.expires.wall)
        {
            ids.remove(anchor_id);
            if ids.is_empty() {
                self.openings
                    .anchor_expiry_wall
                    .remove(&anchor.expires.wall);
            }
        }
        Some(anchor)
    }

    fn anchor_is_referenced(&self, anchor_id: &str) -> bool {
        self.openings
            .anchor_streams
            .get(anchor_id)
            .is_some_and(|streams| !streams.is_empty())
            || (!self.openings.escrow.is_empty()
                && self.openings.anchors.get(anchor_id).is_some_and(|anchor| {
                    // Before OPEN we know the stream ID, not which of the
                    // overlapping offers the owner used. Keep all possible
                    // issuers until the control carrier names the real one.
                    let start = anchor.issuing_stream_id.saturating_add(1);
                    let end = anchor
                        .issuing_stream_id
                        .saturating_add(tunnel_protocol::http_open::SLOTS);
                    self.openings.escrow.range(start..=end).any(|(_, held)| {
                        held.anchor_id.is_none() && anchor.expires.started <= held.received
                    })
                }))
    }

    /// Expire anchors and any data that was held against them. This runs on
    /// the same actor clock as authorization maintenance and uses both clocks
    /// through `DualDeadline`; a suspend or wall-clock reversal therefore
    /// cannot leave a usable first-flight buffer behind.
    pub(super) fn expire_http_open_anchors(&mut self) -> Result<(), ClientError> {
        if !self.http_open_enabled {
            return Ok(());
        }
        let now = Instant::now();
        let wall_now = SystemTime::now();
        let wall_reversed = self.openings.wall_last.is_some_and(|last| wall_now < last);
        self.openings.wall_last = Some(wall_now);
        let mut expired = BTreeSet::new();
        if wall_reversed {
            // A wall-clock reversal is fail-closed: every offer created
            // before the reversal loses its usable dual-clock window.
            expired.extend(self.openings.anchors.keys().cloned());
        } else {
            for ids in self
                .openings
                .anchor_expiry_mono
                .range(..=now)
                .map(|(_, ids)| ids)
            {
                expired.extend(ids.iter().cloned());
            }
            for ids in self
                .openings
                .anchor_expiry_wall
                .range(..=wall_now)
                .map(|(_, ids)| ids)
            {
                expired.extend(ids.iter().cloned());
            }
        }
        for anchor_id in expired {
            let is_expired = self
                .openings
                .anchors
                .get(&anchor_id)
                .is_some_and(|anchor| anchor.expires.expired_at(now, wall_now));
            if !is_expired {
                continue;
            }
            self.remove_http_open_anchor(&anchor_id);
            let reserved = self
                .openings
                .anchor_streams
                .get(&anchor_id)
                .cloned()
                .unwrap_or_default();
            for stream_id in reserved {
                // Keep the consumed correlation tombstone for an admitted
                // stream until confirmation/terminal transition. Removing it
                // at expiry would let a late confirmation bypass reply_to
                // binding. Pending OPENs are released instead.
                if !self.streams.contains_key(&stream_id) {
                    self.release_http_open_reserved_stream(stream_id);
                }
            }
            if !self.anchor_is_referenced(&anchor_id) {
                self.openings.anchor_streams.remove(&anchor_id);
            }
            let streams = self
                .openings
                .escrow
                .iter()
                .filter_map(|(&stream_id, escrow)| {
                    (escrow.anchor_id.as_deref() == Some(anchor_id.as_str())).then_some(stream_id)
                })
                .collect::<Vec<_>>();
            for stream_id in streams {
                self.clear_http_open_escrow(stream_id, true)?;
            }
        }
        let expired_escrow = self
            .openings
            .escrow
            .iter()
            .filter_map(|(&stream_id, escrow)| {
                escrow
                    .expires
                    .expired_at(now, wall_now)
                    .then_some(stream_id)
            })
            .collect::<Vec<_>>();
        for stream_id in expired_escrow {
            self.clear_http_open_escrow(stream_id, true)?;
        }
        Ok(())
    }

    /// Retire every unused reservation when writes freeze for a handover or
    /// retained recovery.  A consumed, admitted OPEN keeps its anchor and
    /// reply correlation until confirmation; only its private early-data
    /// escrow is reset.  Pre-admission reservations are released entirely.
    pub(super) fn retire_http_open_state(&mut self) {
        let streams = self.openings.escrow.keys().copied().collect::<Vec<_>>();
        for stream_id in streams {
            // The reserved feedback lane is deliberately used for this reset.
            // A carrier which is already unavailable will be handled by its
            // normal rotation/recovery failure path.
            if self.clear_http_open_escrow(stream_id, true).is_err() {
                self.openings.retire_failed = true;
            }
        }
        let mut in_flight_streams = self.streams.keys().copied().collect::<BTreeSet<_>>();
        if let Some(pending) = self.pending_open.as_ref() {
            in_flight_streams.insert(pending.open.stream_id);
        }
        in_flight_streams.extend(
            self.pending_open_queue
                .iter()
                .map(|pending| pending.open.stream_id),
        );
        let reserved_streams = self
            .openings
            .reserved_streams
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for stream_id in reserved_streams {
            if !in_flight_streams.contains(&stream_id) {
                self.release_http_open_reserved_stream(stream_id);
            }
        }
        let in_flight_anchors = self
            .openings
            .reserved_streams
            .values()
            .cloned()
            .collect::<BTreeSet<_>>();
        let anchors = self.openings.anchors.keys().cloned().collect::<Vec<_>>();
        for anchor_id in anchors {
            if !in_flight_anchors.contains(&anchor_id) {
                self.remove_http_open_anchor(&anchor_id);
                self.openings.anchor_streams.remove(&anchor_id);
            }
        }
        self.openings.ready.clear();
    }

    pub(super) fn offer_http_open_anchor(
        &mut self,
        message_id: String,
        issuing_stream_id: u64,
        generation: u64,
        expires: DualDeadline,
    ) {
        self.keep_http_open_anchor(message_id, issuing_stream_id, generation, expires, false);
    }

    pub(super) fn keep_http_open_anchor(
        &mut self,
        message_id: String,
        issuing_stream_id: u64,
        generation: u64,
        expires: DualDeadline,
        renewed: bool,
    ) {
        if !self.http_open_enabled {
            return;
        }
        while self.openings.anchors.len() >= HTTP_OPEN_MAX_ANCHORS {
            let Some(oldest) = self
                .openings
                .anchor_by_stream
                .values()
                .flatten()
                .find(|anchor_id| !self.anchor_is_referenced(anchor_id))
                .cloned()
            else {
                break;
            };
            if self.remove_http_open_anchor(&oldest).is_none() {
                // Keep the bounded offer index self-healing if a test hook or
                // recovery fence left only an orphaned issuing-stream entry.
                self.openings.anchor_by_stream.retain(|_, ids| {
                    ids.retain(|anchor_id| anchor_id != &oldest);
                    !ids.is_empty()
                });
            }
            self.openings.anchor_streams.remove(&oldest);
        }
        if self.openings.anchors.len() >= HTTP_OPEN_MAX_ANCHORS {
            // All live anchors are still referenced by a pending opening;
            // never advertise an OPENED generation whose fresh anchor could
            // not be retained locally.
            return;
        }
        if self.openings.anchors.contains_key(&message_id) {
            return;
        }
        self.openings.anchors.insert(
            message_id.clone(),
            HttpOpenAnchor {
                session_id: self.session.session_id.clone(),
                epoch: self.session.epoch,
                generation,
                issuing_stream_id,
                expires,
                renewed,
            },
        );
        self.openings
            .anchor_by_stream
            .entry(issuing_stream_id)
            .or_default()
            .push(message_id.clone());
        self.openings
            .anchor_expiry_mono
            .entry(expires.monotonic)
            .or_default()
            .insert(message_id.clone());
        self.openings
            .anchor_expiry_wall
            .entry(expires.wall)
            .or_default()
            .insert(message_id);
    }

    pub(super) fn http_open_anchor_slot_available(&self) -> bool {
        self.openings.anchors.len() < HTTP_OPEN_MAX_ANCHORS
            || self
                .openings
                .anchor_by_stream
                .values()
                .flatten()
                .any(|anchor_id| !self.anchor_is_referenced(anchor_id))
    }

    pub(super) fn take_http_open_reservation(
        &mut self,
        open: &Open,
    ) -> Result<Option<PendingHttpOpen>, OpenRefusal> {
        let Some(anchor_id) = open.metadata.get(tunnel_protocol::http_open::RESERVATION) else {
            return Ok(None);
        };
        if !self.http_open_enabled || !self.http_open_eligible(open) {
            return Err(open_refusal::OPEN_ADMISSION_FULL);
        }
        let now = Instant::now();
        let wall_now = SystemTime::now();
        let Some(anchor) = self.openings.anchors.get(anchor_id) else {
            return Err(open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        };
        if anchor.session_id != self.session.session_id
            || anchor.epoch != self.session.epoch
            || anchor.generation != self.active.key.generation
            || anchor.expires.expired_at(now, wall_now)
            || open.stream_id <= anchor.issuing_stream_id
            || open.stream_id
                > anchor
                    .issuing_stream_id
                    .saturating_add(tunnel_protocol::http_open::SLOTS)
            || open.stream_id <= self.openings.last_reserved_stream
        {
            return Err(open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        self.openings.last_reserved_stream = open.stream_id;
        self.openings
            .reserved_streams
            .insert(open.stream_id, anchor_id.clone());
        self.openings
            .anchor_streams
            .entry(anchor_id.clone())
            .or_default()
            .insert(open.stream_id);
        Ok(Some(PendingHttpOpen {
            anchor_id: anchor_id.clone(),
            auth_deadline: anchor.expires,
            generation: anchor.generation,
        }))
    }

    pub(super) fn anchor_for_early_frame(
        &self,
        stream_id: u64,
        generation: u64,
    ) -> Option<DualDeadline> {
        // A consumed stream remains explicitly bound until confirmation. Its
        // selected anchor is retained in the offer map, so this lookup also
        // validates that the anchor was not retired while the OPEN waited.
        if let Some(anchor_id) = self.openings.reserved_streams.get(&stream_id) {
            let now = Instant::now();
            let wall_now = SystemTime::now();
            return self.openings.anchors.get(anchor_id).and_then(|anchor| {
                (anchor.session_id == self.session.session_id
                    && anchor.epoch == self.session.epoch
                    && anchor.generation == generation
                    && !anchor.expires.expired_at(now, wall_now))
                .then_some(anchor.expires)
            });
        }
        if !self.http_open_enabled || stream_id <= self.openings.last_reserved_stream {
            return None;
        }
        let (issuing_stream_id, ids) = self
            .openings
            .anchor_by_stream
            .range(..stream_id)
            .next_back()?;
        let anchor = self.openings.anchors.get(ids.last()?)?;
        let now = Instant::now();
        let wall_now = SystemTime::now();
        (anchor.session_id == self.session.session_id
            && anchor.epoch == self.session.epoch
            && anchor.generation == generation
            && stream_id > *issuing_stream_id
            && stream_id <= issuing_stream_id.saturating_add(tunnel_protocol::http_open::SLOTS)
            && !anchor.expires.expired_at(now, wall_now))
        .then_some(anchor.expires)
    }

    fn early_frame_is_allowed(kind: FrameKind) -> bool {
        matches!(kind, FrameKind::Data | FrameKind::Fin | FrameKind::Reset)
    }

    pub(super) fn escrow_http_open_frame(
        &mut self,
        key: CarrierKey,
        held: HeldFrame,
        expires: DualDeadline,
    ) -> Result<(), ClientError> {
        let frame = held.frame();
        if !Self::early_frame_is_allowed(frame.kind) {
            return self.reject_http_open_frame(&key, frame.stream_id);
        }
        let stream_id = frame.stream_id;
        let payload_bytes = frame.payload.len();
        let now = Instant::now();
        let wall_now = SystemTime::now();
        let (existing_frames, existing_bytes, existing_expires, existing_key) = self
            .openings
            .escrow
            .get(&stream_id)
            .map(|entry| {
                (
                    entry.frames.len(),
                    entry.bytes,
                    entry.expires,
                    Some(&entry.key),
                )
            })
            .unwrap_or((0, 0, expires, None));
        if existing_key.is_some_and(|existing| existing != &key) {
            self.clear_http_open_escrow(stream_id, true)?;
            return self.reject_http_open_frame(&key, stream_id);
        }
        let stream_limit = self.stream_limit().max(1);
        // DATA can arrive before the request shape. Use the negotiated
        // profile ceiling here, then enforce the exact shape at OPEN.
        let (max_bytes, max_frames) = if self.http_open_uploads {
            (
                self.http_window.ceiling(self.http_window_framing),
                tunnel_protocol::http_open::UPLOAD_EARLY_FRAMES,
            )
        } else if self.http_open_256_enabled {
            (
                tunnel_protocol::http_open::POST_EARLY_BYTES,
                tunnel_protocol::http_open::POST_EARLY_FRAMES,
            )
        } else {
            (
                tunnel_protocol::http_open::EARLY_BYTES,
                tunnel_protocol::http_open::EARLY_FRAMES,
            )
        };
        let aggregate_frame_limit = stream_limit.saturating_mul(max_frames);
        // The owner's grants for all streams already share this pool.
        let aggregate_byte_limit = stream_limit
            .saturating_mul(max_bytes)
            .min(tunnel_protocol::HttpWindow::LARGE_POOL_BYTES);
        if (existing_frames == 0 && self.openings.escrow.len() >= stream_limit)
            || existing_frames >= max_frames
            || existing_bytes.saturating_add(payload_bytes) > max_bytes
            || self.openings.escrow_frames >= aggregate_frame_limit
            || self.openings.escrow_bytes.saturating_add(payload_bytes) > aggregate_byte_limit
        {
            if self.openings.escrow.contains_key(&stream_id) {
                return self.clear_http_open_escrow(stream_id, true);
            }
            return self.reject_http_open_frame(&key, stream_id);
        }
        if existing_expires.expired_at(now, wall_now) {
            if self.openings.escrow.contains_key(&stream_id) {
                return self.clear_http_open_escrow(stream_id, true);
            }
            return self.reject_http_open_frame(&key, stream_id);
        }
        if let Err(error) = self.ensure_bulk_retained_capacity(payload_bytes) {
            if self.openings.escrow.contains_key(&stream_id) {
                self.clear_http_open_escrow(stream_id, true)?;
            } else {
                self.reject_http_open_frame(&key, stream_id)?;
            }
            return Err(error);
        }
        let entry = self
            .openings
            .escrow
            .entry(stream_id)
            .or_insert_with(|| HttpOpenEscrow {
                anchor_id: self.openings.reserved_streams.get(&stream_id).cloned(),
                received: now,
                expires,
                key,
                frames: VecDeque::new(),
                bytes: 0,
            });
        entry.frames.push_back(held);
        entry.bytes = entry.bytes.saturating_add(payload_bytes);
        self.openings.escrow_bytes = self.openings.escrow_bytes.saturating_add(payload_bytes);
        self.openings.escrow_frames = self.openings.escrow_frames.saturating_add(1);
        Ok(())
    }

    /// Honor a RESET already buffered on the data socket before an answer
    /// held behind the same queued OPEN can release its request bytes.
    pub(super) async fn progress_http_openings(&mut self) -> Result<(), ClientError> {
        self.flush_http_open_pending_resets()?;
        self.drain_http_open_escrow().await?;
        self.drain_pending_http_authorization().await
    }

    pub(super) async fn drain_http_open_escrow(&mut self) -> Result<(), ClientError> {
        let streams = self.openings.ready.iter().copied().collect::<Vec<_>>();
        for stream_id in streams {
            loop {
                let Some((key, held, bytes)) =
                    self.openings.escrow.get_mut(&stream_id).and_then(|escrow| {
                        let held = escrow.frames.pop_front()?;
                        let bytes = held.frame().payload.len();
                        Some((escrow.key.clone(), held, bytes))
                    })
                else {
                    self.openings.ready.remove(&stream_id);
                    break;
                };
                if let Some(escrow) = self.openings.escrow.get_mut(&stream_id) {
                    escrow.bytes = escrow.bytes.saturating_sub(bytes);
                }
                self.openings.escrow_bytes = self.openings.escrow_bytes.saturating_sub(bytes);
                self.openings.escrow_frames = self.openings.escrow_frames.saturating_sub(1);
                self.handle_frame(key, held).await?;
            }
            if self
                .openings
                .escrow
                .get(&stream_id)
                .is_some_and(|escrow| escrow.frames.is_empty())
            {
                self.openings.escrow.remove(&stream_id);
                self.openings.ready.remove(&stream_id);
            }
        }
        Ok(())
    }

    pub(super) async fn drain_pending_http_authorization(&mut self) -> Result<(), ClientError> {
        let ready = self
            .openings
            .pending_auth
            .keys()
            .copied()
            .filter(|stream_id| self.streams.contains_key(stream_id))
            .collect::<Vec<_>>();
        for stream_id in ready {
            let Some(answer) = self.openings.pending_auth.remove(&stream_id) else {
                continue;
            };
            match answer {
                PendingHttpAuthorization::Confirmed(confirmed) => {
                    self.handle_authorization_confirmed_at(
                        confirmed,
                        Instant::now(),
                        SystemTime::now(),
                    )
                    .await?;
                }
                PendingHttpAuthorization::Invalidated(invalidated) => {
                    self.handle_authorization_invalidated(invalidated).await?;
                }
            }
        }
        Ok(())
    }
}
