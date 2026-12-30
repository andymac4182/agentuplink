use super::super::*;

impl RelayActor {
    /// Never begin consuming an attachment ticket while an idle identity
    /// check blocks that exact session. Recheck at installation too, as
    /// the catalog response can cross a maintenance result.
    pub(in crate::actor) fn attachment_ready(&self, ticket: &Ticket) -> bool {
        let session = self.sessions.get(&ticket.scope()).filter(|session| {
            session.key.session_id == ticket.session_id && session.key.epoch == ticket.epoch
        });
        if session.is_some_and(|session| {
            session
                .lease_maintenance
                .identity_recheck_deadline()
                .is_some()
        }) {
            return false;
        }
        (!self.local_tickets && !ticket.is_catalog_backed())
            || session.is_some_and(|session| session.owner_fencing.is_settled())
    }

    pub(in crate::actor) fn begin_attach_data(
        &mut self,
        identity: TlsIdentity,
        ticket_value: String,
        path: DataPath,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
    ) -> Option<Ticket> {
        if !matches!(identity.role(), CertificateRole::Device { .. }) {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        }
        let spki = identity.spki_sha256().to_hex();
        let now_wall = Utc::now();
        let Some(existing_ticket) = self.tickets.get(&ticket_value).cloned() else {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        };
        if existing_ticket.value != ticket_value
            || existing_ticket.expires_at <= Instant::now()
            || now_wall < existing_ticket.issued_at_wall
            || now_wall >= existing_ticket.expires_at_wall
            || existing_ticket.spki != spki
            || existing_ticket.is_consuming()
            || (existing_ticket.is_catalog_backed()
                && !runtime::attachment_locator_matches(
                    &existing_ticket.value,
                    &existing_ticket.locator_digest,
                ))
        {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        }
        if !self.attachment_ready(&existing_ticket) {
            let _ = response.send(Err(RelayError::Unauthorized));
            return Some(existing_ticket);
        }
        let Some(ticket) = self.tickets.get_mut(&ticket_value) else {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        };
        if ticket.transition(TicketEvent::BeginConsume).is_err() {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        }
        let ticket = ticket.clone();
        // Wake tickets are issued by this actor even in catalog-ticket mode.
        // Read identity and ownership together on the direct path. Catalog
        // tickets must still pass the authoritative consume operation below.
        if (self.local_tickets || ticket.kind == TicketKind::Wake) && !ticket.is_catalog_backed() {
            self.check_ticket(ticket, path, response);
            return None;
        }
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let result = async {
                let device = catalog
                    .resolve_device(&spki, Utc::now())
                    .await
                    .map_err(|error| error.to_string())?;
                let Some(device) = device else {
                    return Ok((None, None, None));
                };
                let owner = catalog
                    .current_owner(device.tenant_id, ticket.device_id, Utc::now())
                    .await
                    .map_err(|error| error.to_string())?;
                let consumed = if ticket.is_catalog_backed() {
                    let consumed = catalog
                        .consume_attachment_ticket(&AttachmentTicketConsumeRequest {
                            ticket: ticket.value.clone(),
                            tenant_id: ticket.tenant_id,
                            device_id: ticket.device_id,
                            spki_fingerprint: ticket.spki.clone(),
                            owner: ticket.owner.clone(),
                            generation: ticket.generation,
                            connection_id: ticket.connection_id.clone(),
                            purpose: ticket.catalog_purpose.clone(),
                            binding_digest: ticket.binding_digest.clone(),
                        })
                        .await
                        .map_err(|error| error.to_string())?;
                    Some(consumed)
                } else {
                    None
                };
                Ok((Some(device), owner, consumed))
            }
            .await;
            send_background_command(
                &cancel,
                &command_tx,
                Command::AttachResolved {
                    spki,
                    ticket: Box::new(ticket),
                    path,
                    response,
                    result: Box::new(result),
                },
            )
            .await;
        });
        None
    }

    pub(in crate::actor) fn begin_attach_forwarded_data(
        &mut self,
        device: DeviceIdentity,
        spki: String,
        ticket_value: String,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
    ) -> Option<Ticket> {
        let now_wall = Utc::now();
        let Some(existing_ticket) = self.tickets.get(&ticket_value).cloned() else {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        };
        if device.spki_fingerprint != spki
            || device.tenant_id != existing_ticket.tenant_id
            || device.device_id != existing_ticket.device_id
            || !device.device_active
            || !device.credential_active
            || device.credential_revoked_at.is_some()
            || device.expires_at <= now_wall
        {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        }
        if existing_ticket.value != ticket_value
            || existing_ticket.expires_at <= Instant::now()
            || now_wall < existing_ticket.issued_at_wall
            || now_wall >= existing_ticket.expires_at_wall
            || existing_ticket.spki != spki
            || existing_ticket.is_consuming()
            || (existing_ticket.is_catalog_backed()
                && !runtime::attachment_locator_matches(
                    &existing_ticket.value,
                    &existing_ticket.locator_digest,
                ))
        {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        }
        if !self.attachment_ready(&existing_ticket) {
            let _ = response.send(Err(RelayError::Unauthorized));
            return Some(existing_ticket);
        }
        let Some(ticket) = self.tickets.get_mut(&ticket_value) else {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        };
        if ticket.transition(TicketEvent::BeginConsume).is_err() {
            let _ = response.send(Err(RelayError::Unauthorized));
            return None;
        }
        let ticket = ticket.clone();
        if self.local_tickets && !ticket.is_catalog_backed() {
            self.check_ticket(ticket, DataPath::Forwarded, response);
            return None;
        }
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let result = async {
                let owner = catalog
                    .current_owner(device.tenant_id, ticket.device_id, Utc::now())
                    .await
                    .map_err(|error| error.to_string())?;
                let consumed = if ticket.is_catalog_backed() {
                    let consumed = catalog
                        .consume_attachment_ticket(&AttachmentTicketConsumeRequest {
                            ticket: ticket.value.clone(),
                            tenant_id: ticket.tenant_id,
                            device_id: ticket.device_id,
                            spki_fingerprint: ticket.spki.clone(),
                            owner: ticket.owner.clone(),
                            generation: ticket.generation,
                            connection_id: ticket.connection_id.clone(),
                            purpose: ticket.catalog_purpose.clone(),
                            binding_digest: ticket.binding_digest.clone(),
                        })
                        .await
                        .map_err(|error| error.to_string())?;
                    Some(consumed)
                } else {
                    None
                };
                Ok((Some(device), owner, consumed))
            }
            .await;
            send_background_command(
                &cancel,
                &command_tx,
                Command::AttachResolved {
                    spki,
                    ticket: Box::new(ticket),
                    path: DataPath::Forwarded,
                    response,
                    result: Box::new(result),
                },
            )
            .await;
        });
        None
    }

    /// Ask Redis, in one read of one moment, whether the ticket's credential
    /// and its session's owner lease still stand. That read is all of the
    /// authority's part: the ticket itself is spent here, where it was made.
    ///
    /// Nothing was changed if no answer comes, so the read goes again, for as
    /// long as the ticket lasts and the exit waits.
    pub(in crate::actor) fn check_ticket(
        &mut self,
        ticket: Ticket,
        path: DataPath,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
    ) {
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let device = tunnel_catalog::DeviceQuery {
                tenant_id: ticket.tenant_id,
                device_id: ticket.device_id,
                spki_fingerprint: ticket.spki.clone(),
            };
            let mut pause = TICKET_CHECK_PAUSE;
            // Bound both the backoff and each in-flight read, including the
            // first one. A late Redis answer cannot extend a ticket's life.
            let deadline = tokio::time::Instant::from_std(ticket.expires_at);
            let check = async {
                loop {
                    match catalog.device_standing(&device, Utc::now()).await {
                        Err(error)
                            if error.is_no_answer()
                                && Instant::now() + pause < ticket.expires_at
                                && !response.is_closed()
                                && !cancel.is_cancelled() =>
                        {
                            tokio::time::sleep(pause).await;
                            if response.is_closed()
                                || cancel.is_cancelled()
                                || Instant::now() >= ticket.expires_at
                            {
                                break Err(error.to_string());
                            }
                            pause *= 2;
                        }
                        result => {
                            break result
                                .map(|standing| (standing.identity, standing.owner, None))
                                .map_err(|error| error.to_string());
                        }
                    }
                }
            };
            let result = tokio::time::timeout_at(deadline, check)
                .await
                .unwrap_or_else(|_| Err("ticket expired".into()));
            send_background_command(
                &cancel,
                &command_tx,
                Command::AttachResolved {
                    spki: ticket.spki.clone(),
                    ticket: Box::new(ticket),
                    path,
                    response,
                    result: Box::new(result),
                },
            )
            .await;
        });
    }

    /// End a session whose first data socket was refused. The exit has done
    /// its part and waits on the control socket for `DATA_READY`, for up to ten
    /// seconds. Released exits know nothing of the refusal, and take the closed
    /// control socket as the word to join again (task row M6-C939).
    ///
    /// Nothing ends for a ticket of a rotation or recovery, which has its own
    /// deadline, for a ticket of an earlier generation, or when another socket
    /// was attached in the meantime.
    pub(in crate::actor) async fn end_session_left_without_data(
        &mut self,
        refused: Option<Ticket>,
    ) {
        let Some(ticket) = refused.filter(|ticket| matches!(ticket.kind, TicketKind::Initial))
        else {
            return;
        };
        let key = self
            .sessions
            .get(&ticket.scope())
            .filter(|session| {
                session.key.session_id == ticket.session_id
                    && session.key.epoch == ticket.epoch
                    && session.generation == ticket.generation
                    && session.connection_id == ticket.connection_id
                    && session.data_tx().is_none()
            })
            .map(|session| session.key.clone());
        if let Some(key) = key {
            self.close_session(&key, AUTHORITY_UNAVAILABLE).await;
        }
    }

    /// Whether the data socket was attached.
    pub(in crate::actor) async fn finish_attach_data(
        &mut self,
        spki: String,
        ticket: Ticket,
        path: DataPath,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
        result: AttachResolvedResult,
    ) -> bool {
        let now_wall = Utc::now();
        if !self.ticket_matches(&ticket) {
            let _ = response.send(Err(RelayError::Unauthorized));
            return false;
        }
        if ticket.expires_at <= Instant::now()
            || now_wall < ticket.issued_at_wall
            || now_wall >= ticket.expires_at_wall
        {
            self.remove_ticket_if_matches(&ticket);
            let _ = response.send(Err(RelayError::Unauthorized));
            return false;
        }
        let (identity_result, owner_result, consumed) = match result {
            Ok(value) => value,
            Err(_) => {
                self.remove_ticket_if_matches(&ticket);
                let _ = response.send(Err(RelayError::Unauthorized));
                return false;
            }
        };
        let valid_identity = identity_result.filter(|record| {
            record.tenant_id == ticket.tenant_id
                && record.device_id == ticket.device_id
                && record.spki_fingerprint == ticket.spki
                && record.device_active
                && record.credential_active
                && record.credential_revoked_at.is_none()
                && record.expires_at > Utc::now()
        });
        let Some(device_identity) = valid_identity else {
            self.remove_ticket_if_matches(&ticket);
            let _ = response.send(Err(RelayError::Unauthorized));
            return false;
        };
        if ticket.is_catalog_backed()
            && consumed
                .as_ref()
                .is_none_or(|consumed| consumed.binding != ticket.catalog_binding())
        {
            self.remove_ticket_if_matches(&ticket);
            let _ = response.send(Err(RelayError::Unauthorized));
            return false;
        }
        let mut result =
            self.attach_data_verified(spki, ticket.clone(), device_identity, owner_result);
        let should_start_recovery = result.is_ok()
            && matches!(
                ticket.kind.candidate_purpose(),
                Some(DataAttachmentPurpose::Recovery { .. })
            );
        let should_quiesce = result.is_ok()
            && matches!(
                ticket.kind.candidate_purpose(),
                Some(DataAttachmentPurpose::RotationCandidate)
            );
        if result.is_ok() {
            self.remove_ticket_if_matches(&ticket);
        } else if let Some(pending) = self.tickets.get_mut(&ticket.value) {
            // A ticket that is not being consumed has nothing to roll back.
            let _ = pending.transition(TicketEvent::RollBack);
        }
        if should_quiesce {
            let key = SessionKey {
                tenant_id: ticket.tenant_id,
                device_id: ticket.device_id,
                session_id: ticket.session_id.clone(),
                epoch: ticket.epoch,
            };
            let now_ms = monotonic_millis();
            if let Ok(registration) = result.as_mut() {
                self.rotation_candidate_attached(&key, path, registration, now_ms);
            }
        }
        if should_start_recovery {
            let key = SessionKey {
                tenant_id: ticket.tenant_id,
                device_id: ticket.device_id,
                session_id: ticket.session_id.clone(),
                epoch: ticket.epoch,
            };
            self.start_recovery_snapshots(&key);
        }
        let attached = result.is_ok();
        self.send_data_registration(response, result).await;
        attached
    }

    pub(in crate::actor) async fn send_control_registration(
        &mut self,
        response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
        registration: ControlRegistration,
    ) {
        if let Some(registration) = send_registration(response, Ok(registration)) {
            // The caller can disappear after admission and before this reply.
            // Drop the receiver before removing the exact session so every
            // queued item releases its shared charge.
            let key = registration.key.clone();
            drop(registration);
            self.disconnect_control(key).await;
        }
    }

    pub(in crate::actor) async fn send_data_registration(
        &mut self,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
        result: Result<DataRegistration, RelayError>,
    ) {
        if let Some(registration) = send_registration(response, result) {
            // The carrier was installed before the reply crossed the oneshot.
            // Reclaim that immutable carrier identity immediately; a later
            // generation cannot match this disconnect.
            self.disconnect_data(registration.carrier).await;
        }
    }

    pub(in crate::actor) fn attach_data_verified(
        &mut self,
        spki: String,
        ticket: Ticket,
        current_identity: DeviceIdentity,
        current_owner: Option<tunnel_catalog::OwnerClaim>,
    ) -> Result<DataRegistration, RelayError> {
        if current_identity.spki_fingerprint != spki {
            return Err(RelayError::Unauthorized);
        }
        let wake_attach = matches!(ticket.kind, TicketKind::Wake);
        let session = self
            .sessions
            .get_mut(&ticket.scope())
            .ok_or(RelayError::Conflict("control connection is not active"))?;
        let attached_key = session.key.clone();
        if session.key.session_id != ticket.session_id
            || session.key.epoch != ticket.epoch
            || session
                .lease_maintenance
                .identity_recheck_deadline()
                .is_some()
            || (ticket.is_candidate() && !session.profile.supports_rotation())
        {
            return Err(RelayError::Unauthorized);
        }
        if (ticket.is_catalog_backed() && !session.owner_fencing.is_acknowledged())
            || (self.local_tickets && !session.owner_fencing.is_settled())
        {
            return Err(RelayError::Unauthorized);
        }
        if !ticket.is_candidate() && session.data_tx().is_some() {
            return Err(RelayError::Conflict("data connection is already active"));
        }
        if session.identity.spki_fingerprint != spki {
            return Err(RelayError::Unauthorized);
        }
        if session.identity.device_version != current_identity.device_version {
            return Err(RelayError::Unauthorized);
        }
        if session.owner.epoch != current_identity.owner_epoch {
            return Err(RelayError::Unauthorized);
        }
        let now_wall = Utc::now();
        let Some(current_owner) = current_owner else {
            return Err(RelayError::Unauthorized);
        };
        if ticket.owner != session.owner
            || current_owner.token != session.owner
            || current_owner.lease_expires_at <= now_wall + OWNER_LEASE_SAFETY_MARGIN_WALL
        {
            return Err(RelayError::Unauthorized);
        }
        let session_queue_messages = if self.options.limits.max_streams_per_device > 64
            && !session.http_openings.large_profile()
        {
            self.options
                .limits
                .max_queue_messages
                .min(RelayLimits::default().max_queue_messages)
        } else {
            self.options.limits.max_queue_messages
        };
        let (data_tx, rx) = mpsc::channel(session_queue_messages);
        let carrier = CarrierKey {
            session: session.key.clone(),
            generation: ticket.generation,
            connection_id: ticket.connection_id.clone(),
        };
        let context = carrier.context();
        let (ended, draining) = (session.end.ended.clone(), session.end.draining.clone());
        if let Some(purpose) = ticket.kind.candidate_purpose() {
            let Some(rotation) = session.rotation.as_mut() else {
                return Err(RelayError::Conflict("rotation candidate is not expected"));
            };
            let Some(attempt) = rotation.attempt.as_ref() else {
                return Err(RelayError::Conflict("rotation candidate is not expected"));
            };
            if rotation.candidate.is_some()
                || attempt.new_generation != ticket.generation
                || attempt.new_connection_id != ticket.connection_id
            {
                return Err(RelayError::Unauthorized);
            }
            match purpose {
                DataAttachmentPurpose::RotationCandidate => {
                    if rotation
                        .state
                        .candidate_ready(attempt, monotonic_millis())
                        .is_err()
                    {
                        return Err(RelayError::Conflict("rotation candidate deadline elapsed"));
                    }
                }
                DataAttachmentPurpose::Recovery {
                    episode_id,
                    attempt_no,
                    closure_digest,
                } => {
                    let Some(recovery) = rotation.recovery.as_ref() else {
                        return Err(RelayError::Conflict("recovery candidate is not expected"));
                    };
                    if recovery.episode_id != *episode_id
                        || recovery.attempt_no != *attempt_no
                        || recovery.progress.closure_digest() != Some(closure_digest.as_str())
                    {
                        return Err(RelayError::Unauthorized);
                    }
                    rotation
                        .state
                        .reserve_recovery_socket(monotonic_millis())
                        .map_err(|_| RelayError::Conflict("recovery candidate deadline elapsed"))?;
                }
            }
        }
        if !ticket.is_candidate() && ticket.generation != session.generation {
            // A stale initial-generation ticket cannot attach once the session
            // has moved on.  Refuse it before DATA_READY is queued so the
            // connector never observes readiness for a carrier that was not
            // installed.
            return Err(RelayError::Unauthorized);
        }
        let ready = wire::encode_control_message(&wire::data_ready(
            &ticket.welcome_message_id,
            &session.key.session_id,
            session.key.epoch,
            ticket.generation,
            &ticket.connection_id,
        ))
        .map_err(|error| RelayError::Protocol(error.to_string()))?;
        let ready = reserve_control_slot(&session.control_tx, &session.queue_budget, ready)
            .map_err(|_| RelayError::Overloaded("control queue is full"))?;
        if wake_attach {
            let rotation = session
                .rotation
                .as_mut()
                .ok_or(RelayError::Conflict("parked rotation is not ready"))?;
            rotation
                .state
                .adopt_parked_wake(ticket.generation, ticket.connection_id.clone())
                .map_err(|_| RelayError::Conflict("park wake generation was rejected"))?;
        }
        ready.send();
        let disconnecting = Arc::new(AtomicBool::new(false));
        let registered = DataCarrier {
            context,
            tx: data_tx,
            disconnecting: Arc::clone(&disconnecting),
        };
        if ticket.is_candidate() {
            let rotation = session
                .rotation
                .as_mut()
                .ok_or(RelayError::Conflict("rotation candidate is not expected"))?;
            rotation.candidate = Some(registered);
            if matches!(
                ticket.kind.candidate_purpose(),
                Some(DataAttachmentPurpose::Recovery { .. })
            ) && let Some(recovery) = rotation.recovery.as_mut()
            {
                // The ticket's digest matched the agreed closure above, so
                // this attempt is past `ClosureAgreed`; a repeat is refused
                // and leaves the attached state as it is.
                let _ = recovery.progress.on_event(RecoveryEvent::CandidateAttached);
            }
        } else {
            session.active_carrier = Some(registered);
            session.told_ready = true;
            if matches!(ticket.kind, TicketKind::Wake) {
                session.generation = ticket.generation;
                session.connection_id = ticket.connection_id.clone();
                session.parked_rotation = None;
                let _ = session.idle_park.transition(idle_park::ParkEvent::Woke);
                session.idle_park.wake_deadline = None;
                session.idle_park.note_busy();
            } else if session.idle_park.is_selected() {
                session.idle_park.note_idle(Instant::now());
            }
        }
        tracing::info!(
            tenant_id = %session.identity.tenant_id,
            device_id = %ticket.device_id,
            session_id = %session.key.session_id,
            epoch = session.key.epoch,
            phase = "data_attached",
        );
        if wake_attach {
            self.finish_park_wake(&attached_key);
        }
        Ok(DataRegistration {
            carrier,
            rx,
            warm: None,
            disconnecting,
            ended,
            draining,
            place: None,
        })
    }
}
