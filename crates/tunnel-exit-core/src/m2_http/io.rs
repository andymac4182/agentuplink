use super::*;

impl M2Actor {
    pub(super) async fn http_read(
        &mut self,
        stream_id: u64,
        reply: oneshot::Sender<DeviceRead>,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            let _ = reply.send(DeviceRead::Closed);
            return Ok(());
        };
        let expired = stream.auth.confirmed()
            && stream
                .auth
                .deadline
                .min(stream.auth.operation_deadline)
                .expired();
        let invalidated = stream.auth.invalidated();
        let input_reset = stream.input.reset();
        let Some(http) = stream.http.as_mut() else {
            let _ = reply.send(DeviceRead::Closed);
            return Ok(());
        };
        if let Some(reason) = http.request.reset_reason() {
            let _ = reply.send(DeviceRead::Reset(reason));
            return Ok(());
        }
        if expired {
            // Authorization is checked before every chunk reaches the
            // handler; an expired stream is reset, never read further.
            let _ = reply.send(DeviceRead::Closed);
            return self.expire_stream(stream_id).await;
        }
        if invalidated || input_reset {
            let _ = reply.send(DeviceRead::Reset(M2_RESET_PROTOCOL));
            return Ok(());
        }
        if reply.is_closed() {
            return Ok(());
        }
        if stream.auth.refresh_in_flight() {
            // Keep the bytes and their receive credit until the new grant
            // permits delivery. A RESET still wakes this reader immediately.
            http.park_reader(reply);
            return Ok(());
        }
        let released = http.serve_read(reply);
        if released > 0 {
            let active_key = self.active.key.clone();
            self.defer_window_update(&active_key, stream_id, released)?;
            // Only this read's own credit is urgent. Nothing is due when the
            // whole request has arrived.
            if self
                .active
                .pending_controls
                .get(&stream_id)
                .is_some_and(|control| control.window_limit.is_some())
            {
                self.flush_pending_carrier_controls_matching(&active_key, Some(stream_id))?;
            }
            self.publish_frame_status(stream_id, FrameKind::Data);
        }
        Ok(())
    }

    /// The room one HTTP chunk has now.  `parked` says the chunk is this
    /// stream's parked write: its bytes are already charged to the session
    /// budget (`DeviceHttpState::retained_bytes`), so the retry asks only
    /// whether the budget still holds, not for the same bytes a second time
    /// (task row M6-C277).
    pub(super) fn http_write_room(
        &self,
        stream_id: u64,
        len: usize,
        parked: bool,
    ) -> Option<WriteRoom> {
        let stream = self.streams.get(&stream_id)?;
        let direction = stream.sequence.direction(Direction::ConnectorToRelay);
        let limits = direction.limits();
        Some(WriteRoom {
            writes_frozen: self.admission.writes_frozen(),
            pending_output: has_pending_output_for_stream(&self.pending_outputs, stream_id),
            sent_bytes: direction.sent_bytes(),
            send_credit: direction.send_credit(),
            replay_bytes: direction.replay_bytes(),
            max_replay_bytes: stream
                .http
                .as_ref()
                .and_then(|http| http.response_limit)
                .map_or(limits.max_replay_bytes, |limit| {
                    limit.min(limits.max_replay_bytes)
                }),
            replay_frames: direction.replay_len(),
            max_replay_frames: limits.max_replay_frames,
            retained_capacity: self
                .ensure_bulk_retained_capacity(if parked { 0 } else { len })
                .is_ok(),
        })
    }

    pub(super) fn http_write_fits(&self, stream_id: u64, len: usize, parked: bool) -> bool {
        self.http_write_room(stream_id, len, parked)
            .is_some_and(|room| room.fits(len))
    }

    pub(super) async fn http_write(
        &mut self,
        stream_id: u64,
        data: Vec<u8>,
        fin: bool,
        reply: oneshot::Sender<bool>,
    ) -> Result<(), ClientError> {
        let writable = self.streams.get(&stream_id).is_some_and(|stream| {
            stream
                .http
                .as_deref()
                .is_some_and(DeviceHttpState::accepts_write)
                && !stream.output.fin()
                && !stream.output.reset()
                && !stream.output.reset_queued()
        });
        if !writable {
            let _ = reply.send(false);
            return Ok(());
        }
        // A write that fits its window can still be refused by the full
        // carrier and pending-output queues (`QueueLimit`): its unsequenced
        // rest parks like a write without credit (task row M6-C277).
        let data = if self.http_write_fits(stream_id, data.len(), false) {
            match self.emit_parked_chunks(stream_id, data).await {
                Ok(None) if fin => return self.http_finish(stream_id, reply).await,
                Ok(None) => {
                    let _ = reply.send(true);
                    return Ok(());
                }
                Ok(Some(rest)) => rest,
                Err(error) => {
                    let _ = reply.send(false);
                    return Err(error);
                }
            }
        } else {
            data
        };
        // Parking also retains bytes. Temporary credit or carrier pressure
        // can wait, but a write without room even to park must release this
        // exchange instead of taking capacity from the next request.
        // HTTP and 9P use the same writer. Either adapter may already
        // have applied the operation, so report an unknown outcome.
        if self.ensure_bulk_retained_capacity(data.len()).is_err() {
            let _ = reply.send(false);
            return self.http_overload(stream_id).await;
        }
        match self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.http.as_mut())
        {
            // The FIN queues behind the parked bytes, and its reply answers
            // for both.
            Some(http) if fin => {
                http.park_write(data, oneshot::channel().0);
                if let Some(reply) = http.defer_finish(reply) {
                    let _ = reply.send(false);
                }
            }
            Some(http) => http.park_write(data, reply),
            None => {
                let _ = reply.send(false);
            }
        }
        self.publish_frame_status(stream_id, FrameKind::Data);
        Ok(())
    }

    /// Sequence (or retain for the carrier) one taken write, chunk by chunk.
    ///
    /// `Ok(None)`: every byte is sequenced or retained in order.
    /// `Ok(Some(rest))`: the carrier and the bounded pending-output queue
    /// both refused a chunk (`QueueLimit`); nothing was sequenced or retained
    /// for `rest`, which the caller parks again.  That refusal is
    /// backpressure, like the credit that parked the write.  Every other
    /// error (sequence exhaustion, a stale or stopped data carrier) is
    /// session-fatal exactly as before.
    pub(super) async fn emit_parked_chunks(
        &mut self,
        stream_id: u64,
        data: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        // A normal HTTP handoff fits one frame. Keep its original allocation
        // whether admitted to replay, queued, or returned for a later retry.
        if !data.is_empty() && data.len() <= MAX_PAYLOAD_LEN {
            let mut output = PendingOutput {
                stream_id,
                kind: FrameKind::Data,
                payload: data,
                reset_reason: None,
            };
            return match self
                .emit_or_defer_with(&mut output, OutputReservation::Ordinary)
                .await
            {
                Ok(()) => Ok(None),
                Err(ClientError::QueueLimit) => Ok(Some(output.payload)),
                Err(error) => Err(error),
            };
        }
        let mut offset = 0;
        while offset < data.len() {
            let end = data.len().min(offset.saturating_add(MAX_PAYLOAD_LEN));
            let chunk = data.get(offset..end).unwrap_or_default().to_vec();
            match self
                .emit_or_defer(PendingOutput {
                    stream_id,
                    kind: FrameKind::Data,
                    payload: chunk,
                    reset_reason: None,
                })
                .await
            {
                Ok(()) => offset = end,
                Err(ClientError::QueueLimit) => {
                    return Ok(Some(if offset == 0 {
                        data
                    } else {
                        data.get(offset..).unwrap_or_default().to_vec()
                    }));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Retry a parked write (and a FIN waiting behind it) after credit, ACK
    /// or a writer thaw may have made room.
    ///
    /// The write and the FIN are taken out of the writer state to be
    /// emitted.  If the output queues refuse either (`QueueLimit`), it goes
    /// back where it was and the next retry finds it: the bytes are neither
    /// lost nor sequenced twice, and the FIN stays behind them (task row
    /// M6-C277).  A session-fatal error fails both reply slots explicitly.
    pub(in crate::m2_runtime) async fn retry_http_parked(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let held_reset = self
            .streams
            .get(&stream_id)
            .and_then(|stream| stream.http.as_ref())
            .and_then(|http| http.held_reset);
        if let Some(reason) = held_reset {
            // Its RESULT_STATUS goes first, on control.  It waits while the
            // critical spill has no room beyond its fixed allowance, and is
            // dropped when another RESET of this stream was queued meanwhile:
            // that RESET, not this one, is the stream's outcome.
            if !self.http_send_held_status(stream_id)? {
                return Ok(());
            }
            // The RESET already failed everything the writer held.  It is
            // dropped as sequenced, or as superseded when another RESET of
            // this stream was queued meanwhile.
            return match self.http_emit_reset(stream_id, reason).await {
                Ok(()) => {
                    if let Some(http) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.http.as_mut())
                    {
                        http.held_reset = None;
                    }
                    Ok(())
                }
                Err(ClientError::QueueLimit) => Ok(()),
                Err(error) => Err(error),
            };
        }
        let parked = self
            .streams
            .get(&stream_id)
            .and_then(|stream| stream.http.as_deref())
            .and_then(DeviceHttpState::parked_len);
        if let Some(len) = parked {
            if !self.http_write_fits(stream_id, len, true) {
                return Ok(());
            }
            let Some((data, reply)) = self
                .streams
                .get_mut(&stream_id)
                .and_then(|stream| stream.http.as_deref_mut())
                .and_then(DeviceHttpState::take_parked)
            else {
                return Ok(());
            };
            match self.emit_parked_chunks(stream_id, data).await {
                Ok(None) => {
                    let _ = reply.send(true);
                }
                Ok(Some(rest)) => {
                    match self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.http.as_mut())
                    {
                        Some(http) => http.repark_write(rest, reply),
                        None => {
                            let _ = reply.send(false);
                        }
                    }
                    self.publish_frame_status(stream_id, FrameKind::Data);
                    return Ok(());
                }
                Err(error) => {
                    let _ = reply.send(false);
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        let after_fin = stream.input.fin();
                        if let Some(http) = stream.http.as_mut() {
                            http.abort(M2_RESET_PROTOCOL, after_fin);
                        }
                    }
                    return Err(error);
                }
            }
        }
        let Some(reply) = self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.http.as_deref_mut())
            .and_then(DeviceHttpState::take_deferred_finish)
        else {
            return Ok(());
        };
        match self.http_emit_fin(stream_id).await {
            Ok(()) => {
                let _ = reply.send(true);
                Ok(())
            }
            Err(ClientError::QueueLimit) => {
                match self
                    .streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.http.as_mut())
                {
                    Some(http) => http.hold_finish(reply),
                    None => {
                        let _ = reply.send(false);
                    }
                }
                Ok(())
            }
            Err(error) => {
                let _ = reply.send(false);
                Err(error)
            }
        }
    }

    /// A response can arrive between carrier loss and the peer's snapshot.
    /// It is already charged but the handler still awaits its reply. If the
    /// validated replay needs that space, fail only enough parked exchanges
    /// to make room, largest first. Never discard sequenced DATA or an
    /// acknowledged write. A held FIN shares its write's failure.
    pub(in crate::m2_runtime) async fn make_room_for_peer_replay(
        &mut self,
    ) -> Result<(), ClientError> {
        let short = |actor: &Self| {
            let missing = actor.missing_peer_replay_bytes();
            missing > 0
                && actor
                    .retained_without_writer()
                    .saturating_add(actor.bulk_headroom())
                    .saturating_add(missing)
                    > actor.config.limits.max_queue_bytes
        };
        if !short(self) {
            return Ok(());
        }
        let mut parked = self
            .streams
            .iter()
            .filter_map(|(&id, stream)| {
                let len = stream.http.as_ref()?.parked_len()?;
                (len > 0).then_some((len, id))
            })
            .collect::<Vec<_>>();
        parked.sort_unstable();
        for (_, id) in parked.into_iter().rev() {
            self.http_overload(id).await?;
            // Abandoning this request can also release buffered input
            // and remove some of the missing DATA from our obligations.
            if !short(self) {
                break;
            }
        }
        Ok(())
    }

    /// Retry parked writes, held FINs and resets when admission resumes and on the tick.
    pub(in crate::m2_runtime) async fn retry_all_http_parked(&mut self) -> Result<(), ClientError> {
        let parked = self
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream
                    .http
                    .as_deref()
                    .is_some_and(DeviceHttpState::awaits_retry)
            })
            .map(|(stream_id, _)| *stream_id)
            .collect::<Vec<_>>();
        for stream_id in parked {
            self.retry_http_parked(stream_id).await?;
        }
        Ok(())
    }

    /// Whether the exchange's own `RESULT_STATUS` may take a place in the
    /// critical-control spill now.
    ///
    /// The spill's fixed allowance belongs to the replies the control
    /// channel itself owes (PONG, rotation and recovery replies), and the
    /// actor stops reading control while less than that allowance is free
    /// (`control_read_ready`, task row M6-C120).  A handler's RESET is not
    /// read from control, so that gate does not hold it back: up to one
    /// status per live exchange could fill the allowance and the next
    /// critical reply, or the status itself, would end the session with
    /// `QueueLimit` (task row M6-C303).  A status therefore waits, with its
    /// RESET, while the gate is closed.
    pub(super) fn http_status_has_spill_room(&self) -> bool {
        self.control_read_ready()
    }

    /// Send the `RESULT_STATUS` held with this stream's held RESET, if any.
    /// `Ok(true)`: nothing is left to send before the RESET.  `Ok(false)`:
    /// the status still waits for spill room, so the RESET waits too.
    pub(super) fn http_send_held_status(&mut self, stream_id: u64) -> Result<bool, ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(true);
        };
        let superseded = stream.output.reset() || stream.output.reset_queued();
        let Some(http) = stream.http.as_mut() else {
            return Ok(true);
        };
        if superseded {
            http.held_status = None;
            return Ok(true);
        }
        let Some(status) = http.held_status.clone() else {
            return Ok(true);
        };
        if !self.http_status_has_spill_room() {
            return Ok(false);
        }
        match self.send_critical_message(status, None) {
            Ok(()) => {
                if let Some(http) = self
                    .streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.http.as_mut())
                {
                    http.held_status = None;
                }
                Ok(true)
            }
            Err(ClientError::QueueLimit) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn http_emit_reset(
        &mut self,
        stream_id: u64,
        reason: u16,
    ) -> Result<(), ClientError> {
        let reset = PendingOutput {
            stream_id,
            kind: FrameKind::Reset,
            payload: Vec::new(),
            reset_reason: Some(reason),
        };
        if reason == tunnel_protocol::reset_reason::AUTHORIZATION_STALE {
            // Preserve the lapse's reserved terminal slot even when its
            // RESULT_STATUS had to wait for the control writer.
            self.emit_terminal(reset).await
        } else {
            self.emit_or_defer(reset).await
        }
    }

    pub(super) async fn http_emit_fin(&mut self, stream_id: u64) -> Result<(), ClientError> {
        self.emit_or_defer(PendingOutput {
            stream_id,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        })
        .await
    }

    pub(super) async fn http_finish(
        &mut self,
        stream_id: u64,
        reply: oneshot::Sender<bool>,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            let _ = reply.send(false);
            return Ok(());
        };
        if stream.output.fin() || stream.output.reset() || stream.output.reset_queued() {
            let _ = reply.send(false);
            return Ok(());
        }
        let Some(http) = stream.http.as_mut() else {
            let _ = reply.send(false);
            return Ok(());
        };
        if http.held_reset.is_some() {
            // This exchange's RESET waits for queue room: no FIN precedes it.
            let _ = reply.send(false);
            return Ok(());
        }
        let Some(reply) = http.defer_finish(reply) else {
            return Ok(());
        };
        match self.http_emit_fin(stream_id).await {
            Ok(()) => {
                let _ = reply.send(true);
                Ok(())
            }
            // The full queues refused the FIN: hold it for the tick's retry
            // instead of ending the session (task row M6-C277).
            Err(ClientError::QueueLimit) => {
                match self
                    .streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.http.as_mut())
                {
                    Some(http) => http.hold_finish(reply),
                    None => {
                        let _ = reply.send(false);
                    }
                }
                Ok(())
            }
            Err(error) => {
                let _ = reply.send(false);
                Err(error)
            }
        }
    }

    /// The handler may already have run. Cancel the exchange, keep
    /// sequencing later frames and never grant fresh credit for discarded
    /// DATA. Delivery and authorization end only for this stream.
    pub(in crate::m2_runtime) async fn http_overload(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        if let Some(stream) = self.streams.get_mut(&stream_id)
            && !stream
                .sequence
                .direction(Direction::RelayToConnector)
                .discarding_data()
        {
            // The exit totals retained bytes directly from the sequence
            // state, so there is no separate counter to release here.
            let _ = stream
                .sequence
                .abandon_receive_data(Direction::RelayToConnector);
        }
        let detail = tunnel_http_bridge::ResetDetail {
            code: tunnel_http_bridge::HttpErrorCode::StreamInterrupted,
            execution: tunnel_http_bridge::Execution::Unknown,
        };
        self.http_reset(
            stream_id,
            tunnel_http_bridge::reset_reason_for(detail),
            tunnel_http_bridge::result_outcome(detail),
            detail.code.as_str(),
            detail.execution.as_str(),
        )
        .await
    }

    pub(super) async fn http_reset(
        &mut self,
        stream_id: u64,
        reason: u16,
        outcome: &'static str,
        code: &'static str,
        execution: &'static str,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        let after_fin = stream.input.fin();
        if let Some(http) = stream.http.as_mut() {
            http.abort(reason, after_fin);
        }
        if stream.http_reset_pending() {
            // An authorization lapse already queued a bare RESET. The bridge
            // has now proved that no handler ran, so say that too.
            if execution == tunnel_http_bridge::Execution::NotDispatched.as_str()
                && stream.operation == HTTP_FORWARD_OPERATION
            {
                self.http_report_not_dispatched(stream_id, outcome, code, execution)?;
            }
            return Ok(());
        }
        // The exchange ends with this RESET: nothing is left to authorize.
        self.end_authorization_at_own_reset(stream_id);
        self.http_queue_reset(stream_id, reason, outcome, code, execution)
            .await
    }

    /// The actor already stopped dispatch and counted this lapse. Keep
    /// the authorization reason on data and send dispatch proof separately.
    pub(in crate::m2_runtime) async fn http_initial_lapse(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let detail = tunnel_http_bridge::ResetDetail {
            code: tunnel_http_bridge::HttpErrorCode::StreamInterrupted,
            execution: tunnel_http_bridge::Execution::NotDispatched,
        };
        self.http_queue_reset(
            stream_id,
            tunnel_protocol::reset_reason::AUTHORIZATION_STALE,
            tunnel_http_bridge::result_outcome(detail),
            detail.code.as_str(),
            detail.execution.as_str(),
        )
        .await
    }

    /// Build this stream's one `RESULT_STATUS`.
    pub(super) fn http_result_status(
        &mut self,
        stream_id: u64,
        outcome: &'static str,
        code: &'static str,
        execution: &'static str,
    ) -> Option<ControlMessage> {
        let stream = self.streams.get_mut(&stream_id)?;
        if let Some(http) = stream.http.as_mut() {
            http.status_reported = true;
        }
        Some(ControlMessage::ResultStatus(ResultStatus::new(
            message_id(),
            self.session.session_id.clone(),
            self.session.epoch,
            stream_id,
            stream.operation_id.clone(),
            outcome,
            Some(ResultDetail {
                code: code.to_owned(),
                execution: execution.to_owned(),
            }),
        )))
    }

    /// Send proof that no handler ran after a RESET that carried none. The
    /// relay waits a short time for it. Without spill room it is dropped and
    /// the caller's outcome stays unknown.
    pub(super) fn http_report_not_dispatched(
        &mut self,
        stream_id: u64,
        outcome: &'static str,
        code: &'static str,
        execution: &'static str,
    ) -> Result<(), ClientError> {
        let unreported = self
            .streams
            .get(&stream_id)
            .and_then(|stream| stream.http.as_ref())
            .is_some_and(|http| !http.status_reported);
        if !unreported || !self.http_status_has_spill_room() {
            return Ok(());
        }
        let Some(status) = self.http_result_status(stream_id, outcome, code, execution) else {
            return Ok(());
        };
        let status = Self::encode_control_message(&status)?;
        match self.send_critical_message(status, None) {
            Ok(()) | Err(ClientError::QueueLimit) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn http_queue_reset(
        &mut self,
        stream_id: u64,
        reason: u16,
        outcome: &'static str,
        code: &'static str,
        execution: &'static str,
    ) -> Result<(), ClientError> {
        // RESULT_STATUS first, on the control socket, so the owner can
        // correlate the detail with the RESET that follows on data.
        let Some(status) = self.http_result_status(stream_id, outcome, code, execution) else {
            return Ok(());
        };
        // A full critical spill must not end the session for one exchange's
        // status, and the status must not take the spill's fixed allowance:
        // it is held with its RESET, one of each per stream, and both are
        // retried in order on the actor tick (task row M6-C303).  The stall
        // is bounded: every spilled control carries a 5 s deadline, and one
        // that expires ends the session as a transport failure.
        let status = Self::encode_control_message(&status)?;
        let sent = if self.http_status_has_spill_room() {
            match self.send_critical_message(status.clone(), None) {
                Ok(()) => true,
                Err(ClientError::QueueLimit) => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        if !sent {
            if let Some(http) = self
                .streams
                .get_mut(&stream_id)
                .and_then(|stream| stream.http.as_mut())
            {
                http.held_reset = Some(reason);
                http.held_status = Some(status);
            }
            return Ok(());
        }
        match self.http_emit_reset(stream_id, reason).await {
            // The full carrier and pending-output queues refused the RESET.
            // Ending the session would end every other stream with it, and
            // dropping the RESET would leave the owner waiting: it is held
            // for this stream and retried on the actor tick (task row
            // M6-C277).
            Err(ClientError::QueueLimit) => {
                if let Some(http) = self
                    .streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.http.as_mut())
                {
                    http.held_reset = Some(reason);
                }
                Ok(())
            }
            result => result,
        }
    }

    /// An owner control `CANCEL` for an HTTP stream: stop the handler at
    /// once, out of band.  The bridge then emits the stream's ordered RESET
    /// with its `RESULT_STATUS` (dispatch knowledge included) through
    /// [`Self::http_reset`].  Returns `true` when the exchange task already
    /// ended, so the caller must emit the RESET itself.
    pub(in crate::m2_runtime) fn http_cancel(&mut self, stream_id: u64) -> bool {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        let after_fin = stream.input.fin();
        let Some(http) = stream.http.as_mut() else {
            return false;
        };
        http.cancel_received = true;
        http.abort(tunnel_protocol::reset_reason::CANCELLED, after_fin);
        http.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Answer the readers that waited for what this turn of the actor
    /// brought. Each read is the one the reader would make once woken, with
    /// the same checks, but costs neither side another turn. A request whose
    /// DATA and FIN arrive together is then one read.
    pub(in crate::m2_runtime) async fn serve_due_readers(&mut self) -> Result<(), ClientError> {
        while let Some(stream_id) = self.due_readers.pop() {
            if let Some(reply) = self
                .streams
                .get_mut(&stream_id)
                .and_then(|stream| stream.http.as_deref_mut())
                .and_then(DeviceHttpState::take_due_reader)
            {
                self.http_read(stream_id, reply).await?;
            }
        }
        Ok(())
    }

    /// Deliver post-authorization request DATA to the HTTP reader.
    pub(in crate::m2_runtime) fn http_dispatch_payload(
        &mut self,
        stream_id: u64,
        payload: Vec<u8>,
    ) {
        if let Some(http) = self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.http.as_mut())
        {
            http.accept_payload(payload);
            self.due_readers.push(stream_id);
        }
    }

    /// The request FIN half-closes only the request direction.
    pub(in crate::m2_runtime) fn http_dispatch_fin(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.input.transition(InputEvent::Fin);
            if let Some(http) = stream.http.as_mut() {
                http.accept_fin();
                self.due_readers.push(stream_id);
            }
        }
    }

    /// Record a peer or local RESET on an HTTP stream.
    pub(in crate::m2_runtime) fn http_abort(&mut self, stream_id: u64, reason: u16) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            let after_fin = stream.input.fin()
                || stream
                    .pending
                    .iter()
                    .any(|input| matches!(input, BufferedInput::Fin));
            if let Some(http) = stream.http.as_mut() {
                http.abort(reason, after_fin);
            }
        }
    }
}
