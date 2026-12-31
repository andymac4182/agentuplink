mod control;
mod data_attach;
mod forgets;
mod streams;

use super::*;

impl RelayActor {
    pub(super) async fn dispatch_echo(&mut self, request: DispatchRequest) {
        let _ = self.admit_unary_echo(request, true);
    }

    /// Dispatch one finite unary echo, holding it across a scheduled rotation
    /// freeze when `hold` is set (task row M3-15).  `hold` is false only when
    /// a held echo is re-dispatched after its freeze ended.
    pub(super) fn admit_unary_echo(
        &mut self,
        request: DispatchRequest,
        hold: bool,
    ) -> freeze_hold::Admission {
        let DispatchRequest {
            consumer,
            device_id,
            service_id,
            grant,
            body,
            consumer_expires_at,
            response,
        } = request;
        if response.is_closed() {
            return freeze_hold::Admission::Refused;
        }
        if body.len() > self.options.limits.max_body_bytes {
            let _ = response.send(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        if grant.tenant_id != consumer.tenant_id
            || grant.principal_id != consumer.principal_id
            || grant.device_id != device_id
            || grant.service_id != service_id
            || !grant.permissions.allows(crate::ECHO_OPERATION)
        {
            let _ = response.send(EchoOutcome::Failure {
                code: "FORBIDDEN",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        let scope = DeviceScope::new(consumer.tenant_id, device_id);
        let configured_stream_limit = self.options.limits.max_streams_per_device;
        let Some(session) = self.sessions.get_mut(&scope) else {
            let _ = response.send(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        };
        if session.identity.tenant_id != consumer.tenant_id {
            let _ = response.send(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        let park_hold = Self::park_hold_needed(session);
        if park_hold && !session.owner_fencing.is_settled() {
            let _ = response.send(EchoOutcome::Failure {
                code: "OWNER_FENCING_REQUIRED",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        if park_hold {
            return self.hold_park_echo(DispatchRequest {
                consumer,
                device_id,
                service_id,
                grant,
                body,
                consumer_expires_at,
                response,
            });
        }
        if !session
            .active_carrier
            .as_ref()
            .is_some_and(DataCarrier::accepts_open)
        {
            let _ = response.send(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        if session.owner_fencing.is_awaiting_ack() {
            let _ = response.send(EchoOutcome::Failure {
                code: "OWNER_FENCING_REQUIRED",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        if session.lease_maintenance.blocks_admission() {
            // An uncertain write and a timed-out identity read both block
            // admission. Only the former has an unresolved write outcome.
            let _ = response.send(EchoOutcome::Failure {
                code: if session.lease_maintenance.is_outcome_unknown() {
                    "OWNER_AUTHORITY_UNKNOWN"
                } else {
                    AUTHORITY_UNAVAILABLE
                },
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        if Self::rotation_frozen(session) {
            // The finite echo also enters `session.pending`, which is part of
            // the immutable QUIESCE roster, so it may not be admitted during a
            // freeze.  A scheduled attempt's freeze holds it, bounded, and
            // dispatches it once the freeze ends (task row M3-15); past the
            // bound or with the hold full it is refused `ROTATION_FREEZE`.
            // Recovery is a fault state and keeps the retryable overload the
            // protocol permits (docs/protocol.md "Quiesce admission").
            if !freeze_hold::attempt_frozen(session) {
                let _ = response.send(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
                return freeze_hold::Admission::Refused;
            }
            if !hold {
                let _ = response.send(EchoOutcome::Failure {
                    code: freeze_hold::ROTATION_FREEZE_ECHO_CODE,
                    execution: "not_dispatched",
                });
                return freeze_hold::Admission::Refused;
            }
            let session_key = session.key.clone();
            let handshake_timeout_ms = session
                .rotation
                .as_ref()
                .map_or(0, |rotation| rotation.state.config().handshake_timeout_ms);
            return self.hold_request(
                scope,
                session_key,
                handshake_timeout_ms,
                freeze_hold::HeldKind::Echo(DispatchRequest {
                    consumer,
                    device_id,
                    service_id,
                    grant,
                    body,
                    consumer_expires_at,
                    response,
                }),
                None,
            );
        }
        // Finished unary echoes still awaiting their owner STREAM_FORGET
        // hold a connector retention slot each; together with the live ones
        // they obey the same retained-table factor as M2 streams, so a
        // stalled FORGET publication degrades to a typed, retryable refusal
        // here instead of a connector-side REJECTED (M7-C92).
        // Unary echo never consumes the owner-local HTTP profile's larger
        // stream allowance.
        let stream_limit = Self::stream_limit_for_session(configured_stream_limit, session, false);
        let retained_limit = stream_limit
            .max(1)
            .saturating_mul(RETAINED_ECHO_STREAM_FACTOR);
        let pending_limit = self
            .options
            .limits
            .records_per_stream(session.http_openings.large_profile());
        if session.pending.len() >= pending_limit
            || session.pending.len() >= stream_limit
            || session
                .pending
                .len()
                .saturating_add(session.unary_tombstones.len())
                >= retained_limit
        {
            let _ = response.send(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        if session.queued_bytes.saturating_add(body.len())
            > session
                .queue_budget
                .limit()
                .min(self.options.limits.max_queue_bytes)
        {
            let _ = response.send(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        let sequence = UNARY_ECHO_DATA_SEQUENCE;
        let Some(stream_id) = allocate_stream_id(&mut session.next_stream_id) else {
            let _ = response.send(EchoOutcome::Failure {
                code: "STREAM_LIMIT",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        };
        let operation_id = Uuid::new_v4();
        let queued_len = body.len();
        let permission = self.grant_digests.bind_unary(grant);
        let open = wire::open(wire::OpenRequest {
            session_id: &session.key.session_id,
            epoch: session.key.epoch,
            stream_id,
            operation_id: operation_id
                .hyphenated()
                .encode_lower(&mut Uuid::encode_buffer()),
            service_id: service_id
                .hyphenated()
                .encode_lower(&mut Uuid::encode_buffer()),
            body_len: body.len(),
            grant_revision: permission.revision,
            digest: &permission.digest,
            operation: "echo",
            fs_capabilities: None,
            http_pool_scope: None,
        });
        let initial_send_window = open.initial_send_window;
        let initial_receive_window = open.initial_receive_window;
        let open = match wire::encode_open(open) {
            Ok(value) => value,
            Err(_) => {
                let _ = response.send(EchoOutcome::Failure {
                    code: "CONTROL_LIMIT",
                    execution: "not_dispatched",
                });
                return freeze_hold::Admission::Refused;
            }
        };
        if !session.queue_budget.reserve_data(queued_len) {
            let _ = response.send(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution: "not_dispatched",
            });
            return freeze_hold::Admission::Refused;
        }
        session.pending.insert(
            stream_id,
            PendingEcho {
                operation_id: open.operation_id,
                forget: UnaryForgetIdentity {
                    open_message_id: open.message_id,
                    body_len: queued_len as u64,
                    initial_send_window,
                    initial_receive_window,
                    peer_acked: 0,
                    response_sequence: 0,
                },
                send_sequence: sequence,
                response,
                response_sequence: 0,
                response_body: Vec::new(),
                challenge_id: None,
                consumer,
                service_id,
                permission,
                consumer_expires_at,
                body,
                created_at: Instant::now(),
                exchange: UnaryExchange::AwaitingChallenge,
                connector: UnaryConnector::NotAdmitted,
            },
        );
        session.queued_bytes = session.queued_bytes.saturating_add(queued_len);
        if queue_control(&session.control_tx, &session.queue_budget, open.text).is_err() {
            if let Some(pending) = session.pending.remove(&stream_id) {
                release_pending_budget(session, &pending);
                let _ = pending.response.send(EchoOutcome::Failure {
                    code: "CONTROL_UNAVAILABLE",
                    execution: "not_dispatched",
                });
            }
            return freeze_hold::Admission::Refused;
        }
        session.idle_park.note_busy();
        tracing::debug!(
            tenant_id = %session.identity.tenant_id,
            device_id = %device_id,
            session_id = %session.key.session_id,
            epoch = session.key.epoch,
            stream_id,
            operation_id = %operation_id,
            service_id = %service_id,
            bytes = queued_len,
            phase = "stream_admitted",
        );
        freeze_hold::Admission::Admitted
    }

    /// Admit one long-lived M2 echo stream.  The HTTP layer has already
    /// authenticated the consumer and resolved the catalog grant; the actor
    /// repeats the tenant/device/service checks while it owns the live
    /// session and allocates the logical stream ID without wrapping.
    #[cfg(test)]
    pub(super) fn open_echo_stream(
        &mut self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: GrantSnapshot,
        consumer_expires_at: chrono::DateTime<Utc>,
        response: oneshot::Sender<Result<ConsumerStreamRegistration, RelayError>>,
    ) {
        self.open_echo_stream_with_request_id(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            None,
            response,
        );
    }

    #[allow(clippy::too_many_arguments)] // Exact authorization, lifetime, request, and reply context.
    pub(super) fn open_echo_stream_with_request_id(
        &mut self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: impl Into<StreamOpenContext>,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        response: oneshot::Sender<Result<ConsumerStreamRegistration, RelayError>>,
    ) {
        self.open_consumer_stream(
            consumer,
            device_id,
            service_id,
            context,
            consumer_expires_at,
            request_id,
            StreamAdmissionReply::Echo(response),
        );
    }

    /// Admit one consumer logical stream: the echo record stream, or an
    /// `http-forward/1` stream when `response` is the HTTP reply.  Both share
    /// every admission, authorization, limit and sequence rule; only the
    /// grant operation, the OPEN operation name and the stream's HTTP state
    /// differ.
    #[allow(clippy::too_many_arguments)] // Exact authorization, lifetime, request, and reply context.
    pub(super) fn open_consumer_stream(
        &mut self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: impl Into<StreamOpenContext>,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        response: StreamAdmissionReply,
    ) {
        let _ = self.admit_consumer_stream(
            consumer,
            device_id,
            service_id,
            context.into(),
            consumer_expires_at,
            request_id,
            response,
            true,
        );
    }

    /// [`Self::open_consumer_stream`] with the rotation-freeze hold explicit.
    /// `hold` is false only when a held OPEN is re-admitted after its freeze
    /// ended, so an OPEN is never held twice.
    #[allow(clippy::too_many_arguments)] // Exact authorization, lifetime, request, and reply context.
    pub(super) fn admit_consumer_stream(
        &mut self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        StreamOpenContext { grant, admission }: StreamOpenContext,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        response: StreamAdmissionReply,
        hold: bool,
    ) -> freeze_hold::Admission {
        let http = response.is_http();
        let fs = response.is_fs();
        let fs_capabilities = response.fs_capabilities().map(str::to_owned);
        let required_operation = response.operation();
        if grant.valid_until <= Utc::now()
            || consumer_expires_at <= Utc::now()
            || grant.tenant_id != consumer.tenant_id
            || grant.principal_id != consumer.principal_id
            || grant.device_id != device_id
            || grant.service_id != service_id
            || !grant.permissions.allows(required_operation)
        {
            let _ = response.send(Err(RelayError::Forbidden));
            return freeze_hold::Admission::Refused;
        }
        let scope = DeviceScope::new(consumer.tenant_id, device_id);
        let configured_stream_limit = self.options.limits.max_streams_per_device;
        let Some(session) = self.sessions.get_mut(&scope) else {
            let _ = response.send(Err(RelayError::DeviceOffline));
            return freeze_hold::Admission::Refused;
        };
        if !session.profile.supports_rotation() {
            let _ = response.send(Err(RelayError::Conflict(
                "M2 ordered stream is not available",
            )));
            return freeze_hold::Admission::Refused;
        }
        if session.identity.tenant_id != consumer.tenant_id {
            let _ = response.send(Err(RelayError::Forbidden));
            return freeze_hold::Admission::Refused;
        }
        let park_hold = Self::park_hold_needed(session);
        if park_hold && !session.owner_fencing.is_settled() {
            let _ = response.send(Err(RelayError::OwnerNotReady));
            return freeze_hold::Admission::Refused;
        }
        if park_hold {
            return self.hold_park_stream(
                consumer,
                device_id,
                service_id,
                StreamOpenContext { grant, admission },
                consumer_expires_at,
                request_id,
                response,
            );
        }
        if Self::owner_not_ready(session) {
            let _ = response.send(Err(RelayError::OwnerNotReady));
            return freeze_hold::Admission::Refused;
        }
        if Self::rotation_frozen(session) {
            // docs/protocol.md "Quiesce admission": new OPEN admission is paused
            // from QUIESCE until COMMITTED/ABORTED (and throughout recovery) so
            // the immutable roster fixed at quiesce cannot drift.  An OPEN
            // landing mid-attempt would be excluded from the roster and make
            // the pure machine's `frozen()` roster-equality check fail with
            // RosterMismatch, stalling the attempt until the deadline.
            //
            // Task row M3-15 (owner decision, 2026-09-25): a scheduled
            // attempt's freeze holds the OPEN, bounded, and admits it once the
            // freeze ends; nothing reaches the device meanwhile, so the roster
            // is untouched.  Past the bound, or with the hold full, the answer
            // is the distinct `RotationFreeze`.  Recovery is a fault state,
            // not a scheduled freeze, and keeps `OwnerNotReady`.  Streams
            // already admitted continue unaffected.
            if !freeze_hold::attempt_frozen(session) {
                let _ = response.send(Err(RelayError::OwnerNotReady));
                return freeze_hold::Admission::Refused;
            }
            if !hold {
                let _ = response.send(Err(RelayError::RotationFreeze));
                return freeze_hold::Admission::Refused;
            }
            let session_key = session.key.clone();
            let handshake_timeout_ms = session
                .rotation
                .as_ref()
                .map_or(0, |rotation| rotation.state.config().handshake_timeout_ms);
            // A filesystem upgrade is also waited on by the client's own
            // handshake budget, the descriptor's `requestTimeoutSeconds`.
            let fs_handshake = fs.then(|| {
                Duration::from_secs(tunnel_fs_core::default_limits().request_timeout_seconds())
            });
            return self.hold_request(
                scope,
                session_key,
                handshake_timeout_ms,
                freeze_hold::HeldKind::Stream {
                    consumer,
                    device_id,
                    service_id,
                    context: StreamOpenContext { grant, admission },
                    consumer_expires_at,
                    request_id,
                    response,
                },
                fs_handshake,
            );
        }
        // Only a new forward OPEN can use the movement retry. Already
        // held requests keep their original rotation and admission rules.
        if hold
            && http
            && !fs
            && self
                .leaving
                .as_ref()
                .is_some_and(|leaving| leaving.pauses(&scope, tokio::time::Instant::now()))
        {
            let _ = response.send(Err(RelayError::OwnerNotReady));
            return freeze_hold::Admission::Refused;
        }
        let large_http = http && !fs && session.http_windows.is_extended();
        let dedicated_http = request_id.is_none() && response.is_local_proxy();
        let stream_limit =
            Self::stream_limit_for_session(configured_stream_limit, session, dedicated_http);
        let mut windows = session.http_windows;
        let mut active_streams = 0;
        let mut callers_streams = 0;
        for stream in session.streams.values() {
            let active = Self::occupies_connector_stream_slot(stream);
            active_streams += usize::from(active);
            callers_streams +=
                usize::from(active && stream.consumer.principal_id == consumer.principal_id);
            let Some(state) = &stream.http else { continue };
            // Extended HTTP retains the excess above each reserved floor
            // through FORGET. A terminal stream may still hold replay.
            // Legacy and split-v1 continue to account only active slots.
            let reserve = if large_http {
                state.is_http_forward()
            } else {
                active
            };
            if reserve {
                windows.reserve(state);
            }
        }
        let retained_stream_limit = stream_limit.saturating_mul(RETAINED_ECHO_STREAM_FACTOR);
        let journal_full = session.http_reclaim.full(session.streams.len());
        // The relay that took the call keeps places free for other callers.
        // Here the calls from all relays meet, so the same rule holds again.
        let at_share = stream_limit > STANDARD_STREAMS_PER_EXIT
            && self.options.limits.shares_exits()
            && !crate::config::caller_may_take(
                callers_streams,
                stream_limit.saturating_sub(active_streams),
            )
            && !self.options.extension.is_shared_user(&consumer);
        if active_streams >= stream_limit
            || at_share
            || session.streams.len() >= retained_stream_limit
            || journal_full
        {
            // After a freeze many callers can finish in the same turn
            // while FIN and FORGET for those streams are still in flight.
            // The caller already holds bounded ingress and owner permits.
            // Wait before allocating an ID, using the same absolute deadline
            // and session fence as the legacy receive-window wait.
            if dedicated_http
                && session.http_openings.large_profile()
                && let StreamAdmissionReply::Http {
                    response: sender, ..
                } = response
            {
                let wake = session
                    .http_retirement
                    .get_or_insert_with(CancellationToken::new);
                let _ = sender.send(Ok(HttpAdmission::Wait(Box::new(HttpAdmissionWait {
                    wake: vec![wake.clone()],
                    session: session.key.clone(),
                    consumer,
                    grant,
                    request_id,
                }))));
                if journal_full {
                    let waits = &mut self.http_maintenance.reclamation[2];
                    *waits = waits.saturating_add(1);
                }
            } else {
                let _ = response.send(Err(RelayError::StreamLimit));
            }
            return freeze_hold::Admission::Refused;
        }
        if http
            && !fs
            && let Some(block) = windows.legacy_block(session)
            && let StreamAdmissionReply::Http {
                response: sender, ..
            } = response
        {
            let _ = sender.send(match block {
                LegacyBlock::Full => Err(RelayError::StreamLimit),
                LegacyBlock::Wait(closed) => Ok(HttpAdmission::Wait(Box::new(HttpAdmissionWait {
                    wake: closed,
                    session: session.key.clone(),
                    consumer,
                    grant,
                    request_id,
                }))),
            });
            return freeze_hold::Admission::Refused;
        }
        let Some(stream_id) = allocate_stream_id(&mut session.next_stream_id) else {
            let _ = response.send(Err(RelayError::Conflict("stream ID space exhausted")));
            return freeze_hold::Admission::Refused;
        };
        let operation_id = Uuid::new_v4().to_string();
        let operation = if fs {
            FS_STREAM_OPERATION
        } else if http {
            HTTP_FORWARD_STREAM_OPERATION
        } else {
            "echo_stream"
        };
        let pool = (operation == HTTP_FORWARD_STREAM_OPERATION)
            .then_some((session.key.session_id.as_str(), session.key.epoch));
        let (grant, http_pool_scope) = self.grant_digests.bind_stream(grant, pool);
        let mut open = wire::open(wire::OpenRequest {
            session_id: &session.key.session_id,
            epoch: session.key.epoch,
            stream_id,
            operation_id: &operation_id,
            service_id: service_id
                .hyphenated()
                .encode_lower(&mut Uuid::encode_buffer()),
            body_len: 0,
            grant_revision: grant.revision(),
            digest: grant.digest(),
            operation,
            fs_capabilities: fs_capabilities.as_deref(),
            http_pool_scope,
        });
        let mut wide_credit = None;
        if operation == HTTP_FORWARD_STREAM_OPERATION {
            let websocket = matches!(
                &response,
                StreamAdmissionReply::Http {
                    opening: HttpOpening::WebSocket,
                    ..
                }
            );
            let (mut request, mut reply) = windows.for_open(websocket);
            if windows.is_extended() {
                let promised = http_stream::WideCredit::above_standard(request)
                    + http_stream::WideCredit::above_standard(reply);
                wide_credit = self.wide_credit.take(promised);
                if wide_credit.is_none() {
                    request = request.min(tunnel_protocol::HttpWindow::Standard.bytes());
                    reply = reply.min(tunnel_protocol::HttpWindow::Standard.bytes());
                }
            }
            // OPEN states the exit's credits. The owner sends requests and
            // receives responses, the opposite of the exit.
            open.initial_send_window = reply as u64;
            open.initial_receive_window = request as u64;
        }
        // Decided before the opening slot below, whose nonce hashes all the
        // OPEN metadata.
        let body_zstd = match &response {
            StreamAdmissionReply::Http {
                allow_body_zstd, ..
            } => Some(crate::body_zstd::StreamOutcome::decide(
                *allow_body_zstd,
                session.http_body_zstd,
                session
                    .round_trip
                    .is_below(self.options.limits.http_body_zstd_min_rtt),
                // The relay in front of this one does the work of a call
                // that it forwards, and has asked its own switch.
                request_id.is_none() && self.http_forward_diagnostics.body_zstd().busy().is_busy(),
            )),
            StreamAdmissionReply::Echo(_) | StreamAdmissionReply::Fs { .. } => None,
        };
        let uses_body_zstd = body_zstd.is_some_and(crate::body_zstd::StreamOutcome::selected);
        if uses_body_zstd {
            open.metadata.insert(
                tunnel_protocol::HTTP_BODY_ZSTD_KEY.to_owned(),
                tunnel_protocol::HTTP_BODY_ZSTD_V1.to_owned(),
            );
        }
        // Only a request whose shape is known, here or from the ingress relay
        // that forwarded it, can consume a slot.
        // The permit never authorizes bytes. The catalog must still answer
        // the exact context below before the writer is allowed to run.
        let reserved = if let StreamAdmissionReply::Http { opening, .. } = &response {
            session.reserve_http_open(
                &mut open,
                *opening,
                grant.digest(),
                grant.revision(),
                &mut self.http_maintenance.warm_exits,
            )
        } else {
            None
        };
        let send_window = open.initial_receive_window;
        let receive_window = open.initial_send_window;
        let open = match wire::encode_open(open) {
            Ok(value) => value,
            Err(_) => {
                let _ = response.send(Err(RelayError::Protocol(
                    "stream OPEN exceeds the control bound".into(),
                )));
                return freeze_hold::Admission::Refused;
            }
        };
        if queue_control(&session.control_tx, &session.queue_budget, open.text).is_err() {
            let _ = response.send(Err(RelayError::Overloaded("control queue is full")));
            return freeze_hold::Admission::Refused;
        }
        if operation == HTTP_FORWARD_STREAM_OPERATION {
            self.http_maintenance
                .note_initial_response_window(receive_window);
            let count = &mut self.http_maintenance.openings[usize::from(reserved.is_some())];
            *count = count.saturating_add(1);
        }
        if let Some(outcome) = body_zstd {
            self.http_forward_diagnostics.body_zstd().stream(
                outcome,
                &session.key,
                stream_id,
                &operation_id,
            );
        }
        let stream_slots = stream_limit.max(1);
        // Keep enough retained capacity for one legal response record even
        // when the fair-share value is smaller.  The actual aggregate budget
        // remains the session queue budget; this floor prevents a maximum
        // 64 KiB request plus canary from being rejected merely because it
        // spans two tunnel frames.
        let minimum_record_bytes = wire::MAX_BODY_BYTES
            .saturating_add(MAX_ECHO_RESPONSE_EXTRA_BYTES)
            .saturating_add(4);
        // An HTTP stream sends independently of responses, so its replay and
        // reorder capacity must cover the whole advertised window: the
        // connector acknowledges on receipt, so unacknowledged bytes never
        // exceed the window, and credit (not replay capacity) is then the
        // only thing that parks a write.
        let minimum_record_bytes = if http {
            minimum_record_bytes.max(wire::M2_INITIAL_WINDOW_BYTES)
        } else {
            minimum_record_bytes
        };
        // The selected ceiling may exceed this stream's symmetric grant.
        let actual_http_window = if large_http {
            receive_window as usize
        } else {
            0
        };
        let queue_bytes = session.queue_budget.limit();
        let queue_messages = session.control_tx.max_capacity();
        let per_stream_queue = (queue_bytes / stream_slots)
            .max(minimum_record_bytes)
            .max(actual_http_window);
        let frame_floor = if large_http {
            actual_http_window.div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN) + 2
        } else {
            1
        };
        let per_stream_frames = (queue_messages / stream_slots).max(frame_floor);
        let mut limits = tunnel_protocol::sequence::SequenceLimits::new(
            tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_FRAMES,
            tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_BYTES
                .max(actual_http_window)
                .min(per_stream_queue),
            tunnel_protocol::sequence::DEFAULT_MAX_REORDER_FRAMES.min(per_stream_frames),
            tunnel_protocol::sequence::DEFAULT_MAX_REORDER_BYTES
                .max(actual_http_window)
                .min(per_stream_queue),
        );
        if large_http && session.http_response_growth {
            // Credit, not this table, bounds a stream that never grows.
            limits.max_reorder_frames = tunnel_protocol::sequence::MAX_REORDER_FRAMES;
            limits.max_reorder_bytes = tunnel_protocol::HttpWindow::GROWN_BYTES;
        }
        let sequence = match StreamState::with_credits_and_limits(
            stream_id,
            send_window,
            receive_window,
            limits,
        ) {
            Ok(sequence) => sequence,
            Err(error) => {
                let _ = response.send(Err(RelayError::Protocol(error.to_string())));
                return freeze_hold::Admission::Refused;
            }
        };
        let closed = CancellationToken::new();
        let open_refusal = StreamOpenRefusal::default();
        let admission_deadline = Instant::now() + self.options.limits.operation_timeout;
        let registration_key = session.key.clone();
        let (http_state, http_watchers) = if http {
            let (mut state, watchers) = HttpStreamState::new(
                Self::rotation_frozen(session),
                receive_window as usize,
                operation,
            );
            state.reserved_open = reserved.as_ref().map(|(_, _, shape)| *shape);
            state.bulk = matches!(
                &response,
                StreamAdmissionReply::Http {
                    opening: HttpOpening::WebSocket,
                    ..
                }
            )
            .then(http_stream::BulkMark::new);
            state.undecided = reserved.as_ref().map(|_| UndecidedOpen::new(&open_refusal));
            state.wide_credit = wide_credit;
            (Some(state), Some(watchers))
        } else {
            (None, None)
        };
        session.streams.insert(
            stream_id,
            Box::new(M2Stream {
                open_message_id: open.message_id,
                operation_id: open.operation_id,
                request_id,
                service_id,
                consumer,
                grant,
                sequence,
                response_bytes: Vec::new(),
                response_records: Default::default(),
                orphaned_response_records: 0,
                echo_credit_owed: 0,
                credit_reissue_pending: false,
                late_response_records: 0,
                send_bytes: 0,
                receive_bytes: 0,
                opened_at: Instant::now(),
                authorized_until: None,
                consumer_expires_at,
                challenge_id: None,
                authorization_in_flight: false,
                authorization_started_at_ms: None,
                authorization_deadline_ms: None,
                authorization_admission_deadline_ms: None,
                pending_records: Default::default(),
                pending_record_bytes: 0,
                budget_bytes: 0,
                terminal: false,
                pending_terminal: None,
                terminal_fin_failure: false,
                clean_close: CleanCloseRefresh::Open,
                admission: StreamAdmission::OpenPending,
                credit_held: false,
                closed: closed.clone(),
                admission_deadline,
                authorization_failure_code: None,
                http: http_state,
                open_refusal: Arc::clone(&open_refusal),
            }),
        );
        session.idle_park.note_busy();
        let registration = ConsumerStreamRegistration {
            echo_window: http_watchers
                .is_none()
                .then(|| echo::EchoWindow::for_session(&session.queue_budget, &session.round_trip)),
            key: registration_key.clone(),
            stream_id,
            operation_id,
            closed,
            open_refusal,
            place: None,
        };
        match (response, http_watchers) {
            (
                response @ (StreamAdmissionReply::Http { .. } | StreamAdmissionReply::Fs { .. }),
                Some(watchers),
            ) => {
                // The HTTP ingress has no upgrade callback: it owns the
                // registration from this reply onwards.
                registration.claim_admission();
                if let Some(returned) = response.send_http(HttpStreamRegistration {
                    base: registration,
                    request_handoff_capacity: http_stream::request_handoff_capacity(
                        &session.queue_budget,
                    )
                    .min(send_window as usize),
                    peer_reset: watchers.peer_reset,
                    terminal: watchers.terminal,
                    result_status: watchers.result_status,
                    freeze: watchers.freeze,
                    body_zstd: uses_body_zstd,
                }) {
                    self.remove_echo_stream(&returned.base, admission.as_ref());
                }
            }
            (StreamAdmissionReply::Echo(response), _) => {
                self.send_echo_registration(response, registration, admission.as_ref());
            }
            (StreamAdmissionReply::Http { .. } | StreamAdmissionReply::Fs { .. }, None) => {
                unreachable!("a raw-stream admission always creates HTTP stream state")
            }
        }
        if let Some((challenge, offered_at, _)) = reserved {
            self.begin_device_challenge_at(registration_key, challenge, Some(offered_at));
        }
        freeze_hold::Admission::Admitted
    }

    pub(super) fn send_echo_registration(
        &mut self,
        response: oneshot::Sender<Result<ConsumerStreamRegistration, RelayError>>,
        registration: ConsumerStreamRegistration,
        admission: Option<&PeerAdmissionCancellation>,
    ) {
        if let Some(registration) = send_registration(response, Ok(registration)) {
            self.remove_echo_stream(&registration, admission);
        }
    }

    /// Reconcile a consumer whose registration reply was dropped. A pending
    /// OPEN remains until the owner reports OPENED or an exact REJECTED; an
    /// admitted OPEN uses the normal terminal FIN/RESET path before physical
    /// removal. A full or closed queue leaves the exact tombstone for the
    /// actor tick to retry.
    pub(super) fn remove_echo_stream(
        &mut self,
        registration: &ConsumerStreamRegistration,
        admission: Option<&PeerAdmissionCancellation>,
    ) {
        let key = &registration.key;
        let id = registration.stream_id;
        let Some(stream) = self
            .session_for(key)
            .and_then(|session| session.streams.get(&id))
        else {
            return;
        };
        if stream.operation_id != registration.operation_id {
            return;
        }
        // Sample the edge when delivery fails. A pending OPEN retains the
        // cause through its matching OPENED, even if trust changes again.
        let pending = stream.admission.open_pending();
        let peer = if admission.is_some_and(peer_admission_lost) {
            PeerAdmissionAtClose::Cancelled
        } else {
            PeerAdmissionAtClose::LiveOrLocal
        };
        self.close_echo_stream_from(
            key,
            id,
            &registration.operation_id,
            peer_expiry_cause(admission),
            peer,
        );
        if !pending {
            let _ = self.flush_owner_stream_forgets(key);
        }
    }

    /// Fence a stream and release its waiter/application state. The
    /// tombstone keeps replay and reorder bytes for late-frame fencing.
    /// Unsequenced records discarded here need no such retention.
    pub(super) fn release_echo_stream_state(
        stream: &mut M2Stream,
        queue_budget: &QueueBudget,
        release_budget: bool,
    ) {
        stream.publish_if_unsent();
        stream.closed.cancel();
        // Unread HTTP bytes can never be delivered after release; return
        // their charge so the tombstone is reclaimable.
        if let Some(discarded) = stream.http.as_deref_mut().map(HttpStreamState::release) {
            release_m2_bytes(queue_budget, stream, discarded);
        }
        let parked = std::mem::take(&mut stream.pending_record_bytes);
        if release_budget {
            queue_budget.release(stream.budget_bytes);
            stream.budget_bytes = 0;
        } else {
            release_m2_bytes(queue_budget, stream, parked);
        }
        // Partially received response bytes are retained, not cleared: the
        // connector may still complete the record it was answering, and
        // clearing mid-record would misalign every later length prefix on
        // this stream.  The bytes leave with the tombstone at STREAM_FORGET
        // or session end, where their budget charge is released.
        for (_, waiter) in stream.pending_records.drain() {
            let _ = waiter.send(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_INTERRUPTED",
                execution: "unknown",
            }));
        }
        // Every failed response waiter corresponds to one record the
        // connector already holds and may still answer after this close.
        stream.orphaned_response_records = stream
            .orphaned_response_records
            .saturating_add(stream.response_records.len());
        for waiter in stream.response_records.drain() {
            let _ = waiter.send(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_INTERRUPTED",
                execution: "unknown",
            }));
        }
    }

    /// Return the owner-side final cursor only when both logical directions
    /// have reached an authenticated terminal state and no retained work can
    /// still be replayed or delivered. This is derived from live StreamState,
    /// not the local delivery marker alone.
    pub(super) fn owner_stream_forget_state(
        session: &DeviceSession,
        stream: &M2Stream,
    ) -> Option<ResumeDirectionState> {
        // A prior HTTP FIN can be fully ACKed while a later RESET is
        // still waiting for a writer slot. That FIN is not our final cursor.
        if !stream.terminal || stream.admission.open_pending() || stream.pending_terminal.is_some()
        {
            return None;
        }
        // RESET can acknowledge all request bytes before RESULT_STATUS
        // arrives on control. Keep the watch sender with the tombstone
        // until that one outstanding proof resolves or its grace expires.
        if let Some(at) = stream
            .http
            .as_deref()
            .and_then(HttpStreamState::pending_status_deadline)
            && tokio::time::Instant::now() < at
        {
            return None;
        }
        if Self::rotation_blocks_owner_forget(session) {
            return None;
        }
        if !stream.response_bytes.is_empty()
            || !stream.pending_records.is_empty()
            || !stream.response_records.is_empty()
        {
            return None;
        }
        let snapshot = stream.sequence.snapshot();
        let sent = snapshot.direction(Direction::RelayToConnector);
        let received = snapshot.direction(Direction::ConnectorToRelay);
        // Both terminals and all receive/replay cursors are checked from the
        // authoritative sequence state. A short ACK or receive gap retains
        // the tombstone.
        if sent.send_terminal.is_none()
            || sent.send_terminal_sequence != Some(sent.last_emitted)
            || sent.peer_acked < sent.last_emitted
            || sent.replay_floor.is_some()
            || sent.replay_bytes != 0
            || received.receive_terminal.is_none()
            || received.receive_terminal_sequence != Some(received.recv_contiguous)
            || received.recv_contiguous != received.delivered_contiguous
            || received.reorder_frames != 0
            || received.reorder_bytes != 0
            || stream
                .sequence
                .direction(Direction::ConnectorToRelay)
                .ready_len()
                != 0
        {
            return None;
        }
        ResumeDirectionState::from_sequence_snapshot(stream.sequence.stream_id(), sent).ok()
    }

    /// Recheck ordinary FORGET eligibility at publication, including
    /// rotation, admission, delivery and terminal state. Copy the response
    /// ACK from that same live state only for a clean HTTP close. No
    /// tentative ACK survives a failed queue attempt.
    pub(super) fn owner_forget_state_and_http_terminal_ack(
        session: &DeviceSession,
        stream: &M2Stream,
    ) -> Option<(
        ResumeDirectionState,
        Option<tunnel_protocol::HttpTerminalAck>,
    )> {
        let final_state = Self::owner_stream_forget_state(session, stream)?;
        Some((final_state, Self::http_terminal_ack(session, stream)))
    }

    pub(super) fn http_terminal_ack(
        session: &DeviceSession,
        stream: &M2Stream,
    ) -> Option<tunnel_protocol::HttpTerminalAck> {
        if !session.http_reclaim.terminal_ack_enabled()
            || session.owed_acks.contains_key(&stream.sequence.stream_id())
            || !stream
                .http
                .as_deref()
                .is_some_and(HttpStreamState::is_http_forward)
        {
            return None;
        }
        let carrier = session.active_carrier.as_ref()?;
        if !carrier.accepts_open_for(session) {
            return None;
        }

        let relay_to_connector = stream.sequence.direction(Direction::RelayToConnector);
        let connector_to_relay = stream.sequence.direction(Direction::ConnectorToRelay);
        // `owner_stream_forget_state` already established the sequence,
        // delivery, replay and barrier proof. The nested receipt narrows only
        // the terminal kinds: RESETs retain the ordinary format.
        if relay_to_connector.send_terminal() != Some(Terminal::Fin)
            || connector_to_relay.receive_terminal() != Some(Terminal::Fin)
        {
            return None;
        }
        Some(tunnel_protocol::HttpTerminalAck {
            generation: session.generation,
            sequence: connector_to_relay.recv_contiguous(),
            received_bytes: connector_to_relay.received_bytes(),
        })
    }

    /// Whether a stream still counts against the connector's active stream
    /// limit (task row M7-C109).  The connector counts a stream until it has
    /// ended its own direction, which it does only after it processes the
    /// owner's terminal frame; that frame travels on the data socket while
    /// the next OPEN travels on control, so the owner's own terminal latch is
    /// not evidence that the connector has released the slot.  The owner
    /// therefore counts a stream until it has received the connector's own
    /// FIN or RESET, which the connector emitted after releasing its slot,
    /// and counts an OPEN until OPENED or REJECTED settles it (a REJECTED
    /// OPEN leaves the table at its promptly queued FORGET).  Counting on
    /// receipt is conservative: the owner can only over-count relative to
    /// the connector, so an admitted OPEN is never refused "stream limit
    /// reached" after the consumer's upgrade.
    pub(super) fn occupies_connector_stream_slot(stream: &M2Stream) -> bool {
        if !stream.terminal || stream.admission.open_pending() {
            return true;
        }
        stream
            .sequence
            .snapshot()
            .direction(Direction::ConnectorToRelay)
            .receive_terminal
            .is_none()
    }

    /// PREPARING is allowed because the caller queues FORGET before it
    /// constructs QUIESCE. Once quiescing or recovering, roster/replay
    /// references make reclamation unsafe.  One rule for M2 streams and for
    /// unary echo tombstones (M7-C92).
    pub(super) fn rotation_blocks_owner_forget(session: &DeviceSession) -> bool {
        session.rotation.as_ref().is_some_and(|rotation| {
            rotation.recovery.is_some()
                || !matches!(
                    rotation.state.phase(),
                    RotationPhase::Active | RotationPhase::Preparing
                )
        })
    }

    /// The owner FORGET evidence for one unary echo tombstone under the same
    /// rotation rule as [`Self::owner_stream_forget_state`].
    pub(super) fn unary_forget_state(
        session: &DeviceSession,
        stream_id: u64,
        tombstone: &UnaryTombstone,
    ) -> Option<ResumeDirectionState> {
        if Self::rotation_blocks_owner_forget(session) {
            return None;
        }
        tombstone.final_state(stream_id)
    }

    /// Retain one owner FORGET identity before trying the control queue. A
    /// stable message ID makes queue-full retries idempotent; the bounded
    /// stream table, rather than an eviction policy, bounds this map.
    pub(super) fn stage_owner_stream_forget(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        direction: Direction,
        final_state: ResumeDirectionState,
    ) -> bool {
        let Some(session) = self.session_for(key) else {
            return false;
        };
        // M2 streams and unary echo tombstones share one monotonic stream-ID
        // allocator, so an ID names at most one of them.
        let Some(retained_operation) = session
            .streams
            .get(&stream_id)
            .map(|stream| stream.operation_id.as_str())
            .or_else(|| {
                session
                    .unary_tombstones
                    .get(&stream_id)
                    .map(|tombstone| tombstone.operation_id.as_str())
            })
        else {
            return false;
        };
        if retained_operation != operation_id || final_state.stream_id != stream_id {
            return false;
        }
        let limit = Self::stream_limit_for_session(
            self.options.limits.max_streams_per_device,
            session,
            true,
        )
        .max(1)
        .saturating_mul(RETAINED_ECHO_STREAM_FACTOR);
        let pending = self.owner_forgets.entry(key.clone()).or_default();
        if let Some(existing) = pending.get(&stream_id) {
            return existing.operation_id == operation_id
                && existing.direction == direction
                && existing.final_state == final_state;
        }
        if pending.len() >= limit {
            // Never evict an old identity to make room for a new one.
            return false;
        }
        pending.insert(
            stream_id,
            PendingOwnerForget {
                message_id: wire::random_token(),
                operation_id: operation_id.to_owned(),
                direction,
                final_state,
            },
        );
        true
    }

    /// Start one absolute fail-closed window for a critical FORGET that could
    /// not be published. Retries do not extend the deadline: a stalled or
    /// closed authenticated control path must close the owner session instead
    /// of retaining terminal state indefinitely.
    pub(super) fn arm_owner_forget_deadline(&mut self, key: &SessionKey) {
        if let Some(session) = self.session_mut(key) {
            session
                .owner_forget_deadline
                .arm_once(|| Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT);
        }
    }
}
