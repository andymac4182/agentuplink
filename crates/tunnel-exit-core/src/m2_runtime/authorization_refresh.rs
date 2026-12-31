//! Bounded authorization refreshes for established streams.
//! A writer wake can finish an HTTP batch selected by the maintenance timer.

use super::*;
use tunnel_protocol::MAX_AUTHORIZATION_MESSAGE_BYTES;

pub(super) type DueRefreshes = std::vec::IntoIter<(Duration, u64)>;

enum RefreshTrigger {
    Maintenance,
    WriterCapacity,
}

/// Reserve half the slots as a signal only. Returning the permits here
/// lets the normal queue path account for frames, bytes and deadlines.
/// Losing the select releases even a partial reservation.
pub(super) async fn wait_for_refresh_capacity<T>(sender: &mpsc::Sender<T>) -> bool {
    sender
        .reserve_many(sender.max_capacity().div_ceil(2))
        .await
        .is_ok()
}

impl M2Actor {
    fn pending_http_refresh(&self) -> Option<(u64, &M2Stream)> {
        let id = self.pending_authorization_refresh.as_ref()?.stream_id;
        let stream = self.streams.get(&id)?;
        (self.http_open_256_enabled && stream.operation == HTTP_FORWARD_OPERATION)
            .then_some((id, stream))
    }

    pub(super) fn refresh_wake_eligible(&self) -> bool {
        let Some((id, stream)) = self.pending_http_refresh() else {
            return false;
        };
        let writer = &self.control_queue;
        self.pending_open.is_none()
            && self.pending_open_queue.is_empty()
            && self.openings.pending_auth.is_empty()
            && self.pending_critical_controls.is_empty()
            && self.pending_critical_control_bytes == 0
            && !writer.sender.is_closed()
            && writer
                .budget
                .maximum
                .saturating_sub(writer.budget.current())
                >= MAX_AUTHORIZATION_MESSAGE_BYTES
            && stream.can_refresh_authorization()
            && !self.http_stream_settled(id)
    }

    /// Retry the same nonce first. A flush can await expiry processing,
    /// so take fresh clock readings before starting any other challenges.
    pub(super) async fn resume_http_refreshes(&mut self) -> Result<(), ClientError> {
        self.flush_pending_authorization_refresh(Instant::now(), SystemTime::now())
            .await?;
        if let Some(remaining) = self.remaining_http_refreshes.take() {
            self.send_due_refreshes(remaining, RefreshTrigger::WriterCapacity)?;
        }
        Ok(())
    }

    fn send_due_refreshes(
        &mut self,
        mut due: DueRefreshes,
        trigger: RefreshTrigger,
    ) -> Result<(), ClientError> {
        while self.pending_authorization_refresh.is_none() {
            let Some((_, id)) = due.next() else {
                return Ok(());
            };
            // A wake never advances another protocol's timer or jumps
            // past that operation to a later HTTP renewal.
            if matches!(trigger, RefreshTrigger::WriterCapacity)
                && self
                    .streams
                    .get(&id)
                    .is_some_and(|s| s.operation != HTTP_FORWARD_OPERATION)
            {
                return Ok(());
            }
            self.start_authorization_refresh(id, Instant::now(), SystemTime::now())?;
        }
        if !due.as_slice().is_empty() && self.pending_http_refresh().is_some() {
            self.remaining_http_refreshes = Some(due);
        }
        Ok(())
    }

    /// Keep long-lived streams authorized without extending either the
    /// operation deadline or a prior authorization confirmation. Each refresh
    /// gets a fresh challenge and nonce, and dispatch remains buffered while
    /// the bounded confirmation window is in flight.
    pub(super) async fn refresh_authorizations(&mut self) -> Result<(), ClientError> {
        // Rebuild the order at each tick, even when one challenge stays
        // blocked. None of the remaining entries owns a nonce or deadline.
        self.remaining_http_refreshes = None;
        self.flush_pending_authorization_refresh(Instant::now(), SystemTime::now())
            .await?;
        let now = Instant::now();
        let wall_now = SystemTime::now();
        // A stream `expire_stream` already invalidated is not selected again
        // (task row M6-C88): before this, every tick re-ran the expiry for
        // it until the stream was forgotten.
        let expired_ids: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&stream_id, stream)| {
                (!stream.auth.invalidated()
                    && (stream.auth.deadline.expired_at(now, wall_now)
                        || stream.auth.operation_deadline.expired_at(now, wall_now)))
                .then_some(stream_id)
            })
            .collect();
        for stream_id in expired_ids {
            self.expire_stream(stream_id).await?;
        }
        // A stream waiting for the relay's terminal frame after a refused
        // refresh waits no longer than that challenge's deadline.
        let overdue_closes: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&stream_id, stream)| {
                (stream.peer_close_awaited
                    && (stream.auth.deadline.expired_at(now, wall_now)
                        || stream.auth.operation_deadline.expired_at(now, wall_now)))
                .then_some(stream_id)
            })
            .collect();
        for stream_id in overdue_closes {
            self.reset_stream_awaiting_peer_close(stream_id).await?;
        }
        let blocked = self.pending_http_refresh().map(|(id, _)| id);
        if self.pending_authorization_refresh.is_some() && blocked.is_none() {
            return Ok(());
        }
        let now = Instant::now();
        let wall_now = SystemTime::now();
        // Several replies delayed by the same catalog stall can become
        // due together. Use the next bounded writer slots for the grants
        // that expire first. Ties stay in stream order. A previously
        // prepared challenge above always keeps its nonce and priority.
        let mut refreshes: Vec<_> = self
            .streams
            .iter()
            .filter_map(|(&stream_id, stream)| {
                if blocked == Some(stream_id) || !stream.can_refresh_authorization() {
                    return None;
                }
                let deadline = stream.auth.deadline;
                let remaining = deadline
                    .remaining(now)
                    .min(deadline.wall.duration_since(wall_now).unwrap_or_default());
                (remaining <= refresh_lead(stream_id, &stream.operation, deadline))
                    .then_some((remaining, stream_id))
            })
            .collect();
        refreshes.sort_unstable();

        self.send_due_refreshes(refreshes.into_iter(), RefreshTrigger::Maintenance)
    }

    pub(super) fn start_authorization_refresh(
        &mut self,
        stream_id: u64,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        if !stream.can_refresh_authorization()
            || stream.auth.deadline.expired_at(now, wall_now)
            || stream.auth.operation_deadline.expired_at(now, wall_now)
            || self.http_stream_settled(stream_id)
        {
            return Ok(());
        }
        let Some(auth_deadline) = DualDeadline::new(
            now,
            wall_now,
            Duration::from_millis(self.config.limits.grant_timeout_ms),
        ) else {
            return Err(ClientError::Protocol(
                "authorization refresh deadline overflow".to_owned(),
            ));
        };
        let challenge = AuthorizationChallenge::new(
            message_id(),
            self.session.session_id.clone(),
            self.session.epoch,
            stream_id,
            message_id(),
            message_id(),
            stream.service_id.clone(),
            stream.auth.permission_digest.clone(),
            stream.auth.grant_revision,
        );
        let pending = self.prepare_authorization_refresh(challenge, auth_deadline)?;
        self.admit_authorization_refresh(pending)?;
        if self.pending_authorization_refresh.is_some() {
            self.control_queue_counts.renewals_deferred = self
                .control_queue_counts
                .renewals_deferred
                .saturating_add(1);
        }
        Ok(())
    }

    pub(super) fn prepare_authorization_refresh(
        &self,
        challenge: AuthorizationChallenge,
        auth_deadline: DualDeadline,
    ) -> Result<PendingAuthorizationRefresh, ClientError> {
        let message = ControlMessage::AuthorizationChallenge(challenge);
        let encoded = self.encode_control_message_for_session(&message)?;
        let ControlMessage::AuthorizationChallenge(challenge) = message else {
            unreachable!("constructed an authorization challenge")
        };
        Ok(PendingAuthorizationRefresh {
            stream_id: challenge.stream_id,
            challenge_id: challenge.challenge_id,
            nonce: challenge.nonce,
            encoded,
            auth_deadline,
        })
    }

    /// Queue pressure must not change a confirmed stream to refreshing
    /// before its challenge has actually entered the writer queue.
    fn admit_authorization_refresh(
        &mut self,
        pending: PendingAuthorizationRefresh,
    ) -> Result<(), ClientError> {
        let stream_id = pending.stream_id;
        let queued = self.require_control_turn().and_then(|()| {
            self.control_queue
                .try_send_with_deadline(pending.encoded.clone(), Some(pending.auth_deadline))
        });
        match queued {
            Ok(()) => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && stream.auth.transition(AuthEvent::Refresh).is_ok()
                {
                    stream.auth.challenge_id = pending.challenge_id;
                    stream.auth.nonce = pending.nonce;
                    stream.auth.deadline = pending.auth_deadline;
                    if let Some(http) = stream.http.as_mut() {
                        http.pause_dispatch_for_refresh();
                    }
                }
            }
            Err(ClientError::QueueLimit) => {
                self.pending_authorization_refresh = Some(pending);
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Retry the original challenge without changing the nonce or deadline.
    pub(super) async fn flush_pending_authorization_refresh(
        &mut self,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<(), ClientError> {
        let Some(pending) = self.pending_authorization_refresh.take() else {
            return Ok(());
        };
        let stream_id = pending.stream_id;
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        if !stream.can_refresh_authorization() || self.http_stream_settled(stream_id) {
            return Ok(());
        }
        if stream.auth.deadline.expired_at(now, wall_now)
            || stream.auth.operation_deadline.expired_at(now, wall_now)
            || pending.auth_deadline.expired_at(now, wall_now)
        {
            return self.expire_stream(stream_id).await;
        }
        self.admit_authorization_refresh(pending)
    }
}
