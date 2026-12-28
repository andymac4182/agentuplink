use super::*;

impl RelayActor {
    /// M6-C40: whether a device registration is refused because a newer
    /// process of this node holds the node's boot fence.
    pub(super) fn refuse_registration_when_node_fenced(&self) -> bool {
        let fenced = self.node_fence.is_fenced();
        if fenced {
            tracing::debug!(
                phase = "node_fenced_refusal",
                "device registration refused: this relay process is fenced"
            );
        }
        fenced
    }

    pub(super) fn active_sessions_for_user(&self, identity: &DeviceIdentity) -> usize {
        self.active_sessions_by_user
            .get(&UserSessionScope::from_identity(identity))
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn remove_active_session_for_user(&mut self, identity: &DeviceIdentity) {
        let scope = UserSessionScope::from_identity(identity);
        let Some(count) = self.active_sessions_by_user.get_mut(&scope) else {
            // Test fixtures can construct an actor with a manually inserted
            // session.  Such a session was never admitted through this
            // accounting path, so its teardown must not underflow a count.
            return;
        };
        let remove = if *count <= 1 {
            true
        } else {
            *count -= 1;
            false
        };
        if remove {
            self.active_sessions_by_user.remove(&scope);
        }
    }

    pub(super) fn insert_session(&mut self, scope: DeviceScope, session: Box<DeviceSession>) {
        let new_user_scope = UserSessionScope::from_identity(&session.identity);
        let new_session_is_active = !session.closed;
        if let Some(previous) = self.sessions.insert(scope, session) {
            // A replacement cannot inherit a parked writer entry from the
            // fenced predecessor.  The full SessionKey check would make it
            // harmless, but retaining it would keep a stale fleet-map entry
            // after the keyed retry path stopped doing global scans.
            self.http_maintenance.writer_held.remove(&previous.key);
            self.http_maintenance.warm_exits.forget(&previous.key);
            if !previous.closed {
                self.remove_active_session_for_user(&previous.identity);
            }
        }
        if new_session_is_active {
            let count = self
                .active_sessions_by_user
                .entry(new_user_scope)
                .or_default();
            *count += 1;
        }
    }

    pub(super) fn remove_session(&mut self, scope: &DeviceScope) -> Option<Box<DeviceSession>> {
        let mut session = self.sessions.remove(scope)?;
        session.wake_http_admission();
        if !session.closed {
            self.remove_active_session_for_user(&session.identity);
        }
        Some(session)
    }

    /// M6-C40: a fenced relay owns nothing.  End every session with
    /// [`crate::node_fence::NODE_FENCED`]; `close_session` removes it, so
    /// its lease is never renewed again.  The queued release of its owner
    /// record is refused by the catalog like every other owner write of a
    /// fenced boot, and the newer process takes the record over.
    pub(super) async fn close_sessions_when_node_fenced(&mut self) {
        if !self.node_fence.is_fenced() {
            return;
        }
        let keys: Vec<_> = self
            .sessions
            .values()
            .filter(|session| !session.closed)
            .map(|session| session.key.clone())
            .collect();
        for key in &keys {
            self.close_session(key, crate::node_fence::NODE_FENCED)
                .await;
        }
        if !keys.is_empty() {
            tracing::warn!(
                sessions = keys.len(),
                reason = crate::node_fence::NODE_FENCED,
                phase = "node_fenced_sessions_closed",
                "relay ended its device sessions: a newer process of this node holds the node boot fence"
            );
        }
    }

    pub(super) fn begin_register_control(
        &mut self,
        identity: TlsIdentity,
        hello: ControlMessage,
        mut response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
    ) {
        if !matches!(identity.role(), CertificateRole::Device { .. }) {
            let _ = response.send(Err(RelayError::Unauthorized));
            return;
        }
        let device_id = match identity.role_id().parse::<Uuid>() {
            Ok(device_id) => device_id,
            Err(_) => {
                let _ = response.send(Err(RelayError::Unauthorized));
                return;
            }
        };
        let hello = match hello {
            ControlMessage::Hello(hello) => hello,
            _ => {
                let _ = response.send(Err(RelayError::Protocol(
                    "first control message must be HELLO".into(),
                )));
                return;
            }
        };
        if let Err(error) = validate_hello(&hello, device_id) {
            let _ = response.send(Err(error));
            return;
        }
        if self.options.cluster.is_some()
            && !hello
                .features
                .iter()
                .any(|feature| feature == wire::OWNER_FENCING_FEATURE)
        {
            let _ = response.send(Err(RelayError::Protocol(
                "cluster session requires owner-fencing-v1".into(),
            )));
            return;
        }
        if self.is_leaving() {
            let _ = response.send(Err(RelayError::Shutdown));
            return;
        }
        let spki = identity.spki_sha256().to_hex();
        let pending_key = PendingRegistrationKey {
            device_id,
            spki: spki.clone(),
        };
        if !self.pending_registering.insert(pending_key.clone()) {
            // The catalog has not resolved this local credential yet.  Keep
            // the existing bounded admission rejection, but only count a
            // conflict after identity/scope resolution or an OwnerBusy claim.
            let _ = response.send(Err(RelayError::Conflict(
                "device already has an active control connection",
            )));
            return;
        }
        if self
            .sessions
            .len()
            .saturating_add(self.registering.len())
            .saturating_add(self.pending_registering.len())
            > self.options.limits.max_devices
        {
            self.pending_registering.remove(&pending_key);
            let _ = response.send(Err(RelayError::Overloaded(
                "relay device capacity is exhausted",
            )));
            return;
        }

        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let options = self.options.clone();
        let data_connection_id = wire::random_token();
        let issue_in_catalog = options.cluster.is_some() && !self.local_tickets;
        let cancel = self.options.shutdown.clone();
        let node_fence = Arc::clone(&self.node_fence);
        // Parked before the task exists, so a task aborted mid-claim with the
        // actor leaves its armed guard where the actor's end finds it (task
        // row M6-C178).
        let mut owner_cleanup = self.cleanup_state.claims.deposit(
            owner_cleanup_dispatcher(&self.cleanup)
                .cloned()
                .map(OwnerClaimCleanup::new),
        );
        let turns = Arc::clone(&self.admission_turns);
        self.spawn_background(async move {
            let result = async {
                let _turn = admission_turn(turns, &mut response, &cancel).await?;
                let at = Utc::now();
                let device_identity = catalog
                    .resolve_device(&spki, at)
                    .await
                    .map_err(|error| RelayError::Catalog(error.to_string()))?
                    .filter(|record| {
                        record.device_id == device_id
                            && record.spki_fingerprint == spki
                            && record.device_active
                            && record.credential_active
                            && record.credential_revoked_at.is_none()
                            && record.expires_at > at
                    })
                    .ok_or(RelayError::Unauthorized)?;
                let session_id = wire::random_token();
                let lease_expires_at = at
                    + ChronoDuration::from_std(options.owner_lease)
                        .map_err(|_| RelayError::Config("owner lease is invalid".into()))?;
                let owner_request = OwnerClaimRequest {
                    deployment_incarnation: options.deployment_incarnation.clone(),
                    tenant_id: device_identity.tenant_id,
                    device_id,
                    node_id: options.node_id.clone(),
                    boot_id: options.boot_id.clone(),
                    session_id,
                    lease_expires_at,
                };
                if response.is_closed() {
                    return Err(DEVICE_LEFT.into());
                }
                if cancel.is_cancelled() {
                    return Err(RelayError::Shutdown.into());
                }
                owner_cleanup.arm_request(owner_request.clone());
                let claim = match catalog.claim_owner(&owner_request).await {
                    Ok(claim) => {
                        owner_cleanup.arm_token(claim.token.clone());
                        claim
                    }
                    Err(CatalogError::OwnerBusy) => {
                        owner_cleanup.disarm();
                        return Err(RegisterControlFailure::OwnerBusy(device_identity.tenant_id));
                    }
                    // M6-C40: a definite refusal, so nothing was claimed and
                    // there is nothing to release.
                    Err(error)
                        if node_fence.observe_refusal(
                            &error,
                            crate::node_fence::NodeFenceEvidence::Claim,
                        ) =>
                    {
                        owner_cleanup.disarm();
                        return Err(RegisterControlFailure::Relay(RelayError::Catalog(
                            crate::node_fence::NODE_FENCED_REFUSAL.to_owned(),
                        )));
                    }
                    Err(error) => {
                        return Err(RegisterControlFailure::RelayAfterOwnerClaim(
                            RelayError::Catalog(error.to_string()),
                        ));
                    }
                };
                let ticket = if issue_in_catalog {
                    let expires_at = at
                        + ChronoDuration::from_std(wire::TICKET_TTL)
                            .map_err(|_| RelayError::Config("ticket TTL is invalid".into()))?;
                    let purpose = INITIAL_ATTACHMENT_PURPOSE.to_owned();
                    let binding_digest = runtime::attachment_binding_digest(
                        &claim.token,
                        1,
                        &data_connection_id,
                        &purpose,
                    );
                    match catalog
                        .issue_attachment_ticket(&AttachmentTicketIssueRequest {
                            tenant_id: device_identity.tenant_id,
                            device_id,
                            spki_fingerprint: spki.clone(),
                            owner: claim.token.clone(),
                            generation: 1,
                            connection_id: data_connection_id.clone(),
                            purpose,
                            binding_digest,
                            expires_at,
                        })
                        .await
                    {
                        Ok(ticket) => Some(ticket),
                        Err(error) => {
                            return Err(RegisterControlFailure::RelayAfterOwnerClaim(
                                RelayError::Catalog(error.to_string()),
                            ));
                        }
                    }
                } else {
                    None
                };
                Ok((device_identity, claim, ticket))
            }
            .await;
            send_background_command(
                &cancel,
                &command_tx,
                Command::RegisterResolved {
                    device_id,
                    tenant_id: None,
                    spki: spki.clone(),
                    hello: Box::new(hello),
                    data_connection_id,
                    response,
                    owner_cleanup: Box::new(owner_cleanup),
                    result: Box::new(result),
                },
            )
            .await;
        });
    }

    pub(super) fn begin_register_forwarded_control(
        &mut self,
        device: DeviceIdentity,
        spki: String,
        hello: Hello,
        mut response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
    ) {
        if device.spki_fingerprint != spki
            || !device.device_active
            || !device.credential_active
            || device.credential_revoked_at.is_some()
            || device.expires_at <= Utc::now()
        {
            let _ = response.send(Err(RelayError::Unauthorized));
            return;
        }
        if let Err(error) = validate_hello(&hello, device.device_id) {
            let _ = response.send(Err(error));
            return;
        }
        if self.options.cluster.is_some()
            && !hello
                .features
                .iter()
                .any(|feature| feature == wire::OWNER_FENCING_FEATURE)
        {
            let _ = response.send(Err(RelayError::Protocol(
                "cluster session requires owner-fencing-v1".into(),
            )));
            return;
        }
        if self.is_leaving() {
            let _ = response.send(Err(RelayError::Shutdown));
            return;
        }
        let scope = DeviceScope::new(device.tenant_id, device.device_id);
        if self.sessions.contains_key(&scope) || !self.registering.insert(scope.clone()) {
            self.refuse_live_device(&scope, &spki);
            let _ = response.send(Err(RelayError::OwnerBusy));
            return;
        }
        if self
            .sessions
            .len()
            .saturating_add(self.registering.len())
            .saturating_add(self.pending_registering.len())
            > self.options.limits.max_devices
        {
            self.registering.remove(&scope);
            let _ = response.send(Err(RelayError::Overloaded(
                "relay device capacity is exhausted",
            )));
            return;
        }

        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let options = self.options.clone();
        let device_id = device.device_id;
        let tenant_id = device.tenant_id;
        let data_connection_id = wire::random_token();
        let issue_in_catalog = options.cluster.is_some() && !self.local_tickets;
        let cancel = self.options.shutdown.clone();
        let node_fence = Arc::clone(&self.node_fence);
        // Parked before the task exists, so a task aborted mid-claim with the
        // actor leaves its armed guard where the actor's end finds it (task
        // row M6-C178).
        let mut owner_cleanup = self.cleanup_state.claims.deposit(
            owner_cleanup_dispatcher(&self.cleanup)
                .cloned()
                .map(OwnerClaimCleanup::new),
        );
        let turns = Arc::clone(&self.admission_turns);
        self.spawn_background(async move {
            let result = async {
                let _turn = admission_turn(turns, &mut response, &cancel).await?;
                let at = Utc::now();
                let session_id = wire::random_token();
                let lease_expires_at = at
                    + ChronoDuration::from_std(options.owner_lease)
                        .map_err(|_| RelayError::Config("owner lease is invalid".into()))?;
                let owner_request = OwnerClaimRequest {
                    deployment_incarnation: options.deployment_incarnation.clone(),
                    tenant_id: device.tenant_id,
                    device_id,
                    node_id: options.node_id.clone(),
                    boot_id: options.boot_id.clone(),
                    session_id,
                    lease_expires_at,
                };
                if response.is_closed() {
                    return Err(DEVICE_LEFT.into());
                }
                if cancel.is_cancelled() {
                    return Err(RelayError::Shutdown.into());
                }
                owner_cleanup.arm_request(owner_request.clone());
                let claim = match catalog.claim_owner(&owner_request).await {
                    Ok(claim) => {
                        owner_cleanup.arm_token(claim.token.clone());
                        claim
                    }
                    Err(CatalogError::OwnerBusy) => {
                        owner_cleanup.disarm();
                        return Err(RegisterControlFailure::OwnerBusy(device.tenant_id));
                    }
                    // M6-C40: a definite refusal, so nothing was claimed and
                    // there is nothing to release.
                    Err(error)
                        if node_fence.observe_refusal(
                            &error,
                            crate::node_fence::NodeFenceEvidence::Claim,
                        ) =>
                    {
                        owner_cleanup.disarm();
                        return Err(RegisterControlFailure::Relay(RelayError::Catalog(
                            crate::node_fence::NODE_FENCED_REFUSAL.to_owned(),
                        )));
                    }
                    Err(error) => {
                        return Err(RegisterControlFailure::RelayAfterOwnerClaim(
                            RelayError::Catalog(error.to_string()),
                        ));
                    }
                };
                let ticket = if issue_in_catalog {
                    let expires_at = at
                        + ChronoDuration::from_std(wire::TICKET_TTL)
                            .map_err(|_| RelayError::Config("ticket TTL is invalid".into()))?;
                    let purpose = INITIAL_ATTACHMENT_PURPOSE.to_owned();
                    let binding_digest = runtime::attachment_binding_digest(
                        &claim.token,
                        1,
                        &data_connection_id,
                        &purpose,
                    );
                    match catalog
                        .issue_attachment_ticket(&AttachmentTicketIssueRequest {
                            tenant_id: device.tenant_id,
                            device_id,
                            spki_fingerprint: spki.clone(),
                            owner: claim.token.clone(),
                            generation: 1,
                            connection_id: data_connection_id.clone(),
                            purpose,
                            binding_digest,
                            expires_at,
                        })
                        .await
                    {
                        Ok(ticket) => Some(ticket),
                        Err(error) => {
                            return Err(RegisterControlFailure::RelayAfterOwnerClaim(
                                RelayError::Catalog(error.to_string()),
                            ));
                        }
                    }
                } else {
                    None
                };
                Ok((device, claim, ticket))
            }
            .await;
            send_background_command(
                &cancel,
                &command_tx,
                Command::RegisterResolved {
                    device_id,
                    tenant_id: Some(tenant_id),
                    spki,
                    hello: Box::new(hello),
                    data_connection_id,
                    response,
                    owner_cleanup: Box::new(owner_cleanup),
                    result: Box::new(result),
                },
            )
            .await;
        });
    }

    /// Whether a device with this id registers over its own TLS connection.
    /// Its tenant is not known yet.
    pub(super) fn pending_registration(&self, device_id: Uuid) -> bool {
        let first = PendingRegistrationKey {
            device_id,
            spki: String::new(),
        };
        let mut from = self.pending_registering.range(first..);
        from.next().is_some_and(|key| key.device_id == device_id)
    }

    pub(super) async fn enqueue_cleanup(&mut self, owner: OwnerToken) {
        if self.cleanup.is_some() {
            // `close_all` and the actor's `tick` close many sessions with no
            // await in between, so a synchronous `try_send` per session
            // refused every token past the queue's capacity as `saturated`
            // and left it fenced until lease expiry (task rows M6-C185 and
            // M6-C186); the refusal also shut the relay down.  The
            // dispatcher now keeps what the queue has no room for, behind
            // anything already kept, for the next offer or `close_all`'s
            // fenced release; past the backlog's bound it refuses without
            // touching the relay's lifecycle.
            self.offer_owner_backlog();
            if let Some(cleanup) = self.cleanup.as_ref() {
                cleanup.enqueue(owner);
            }
            return;
        }
        // The worker is only absent after shutdown has taken ownership of
        // it. Keep cleanup exact if a late command races with teardown.
        release_owner_bounded(&self.catalog, &owner).await;
    }

    pub(super) async fn finish_register_control(
        &mut self,
        target: RegistrationTarget,
        hello: Hello,
        data_connection_id: String,
        response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
        mut owner_cleanup: Option<OwnerClaimCleanup>,
        result: RegisterResolvedResult,
    ) {
        let RegistrationTarget {
            device_id,
            tenant_id,
            spki,
        } = target;
        self.pending_registering.remove(&PendingRegistrationKey {
            device_id,
            spki: spki.clone(),
        });
        if let Some(tenant_id) = tenant_id {
            self.registering
                .remove(&DeviceScope::new(tenant_id, device_id));
        }
        let (device_identity, claim, catalog_ticket) = match result {
            Ok(value) => value,
            Err(RegisterControlFailure::OwnerBusy(tenant_id)) => {
                if let Some(cleanup) = owner_cleanup.as_mut() {
                    cleanup.disarm();
                }
                self.refuse_live_device(&DeviceScope::new(tenant_id, device_id), &spki);
                let _ = response.send(Err(RelayError::OwnerBusy));
                return;
            }
            Err(RegisterControlFailure::Relay(error)) => {
                if let Some(cleanup) = owner_cleanup.as_mut() {
                    cleanup.disarm();
                }
                let _ = response.send(Err(error));
                return;
            }
            Err(RegisterControlFailure::RelayAfterOwnerClaim(error)) => {
                // The guard still owns the exact token returned by the
                // catalog claim.  Dropping it after this error queues the
                // fenced release even when the caller disappeared.
                let _ = response.send(Err(error));
                return;
            }
        };
        let scope = DeviceScope::new(device_identity.tenant_id, device_id);
        self.registering.remove(&scope);
        // A direct or forwarded registration can finish its catalog claim
        // after the actor has taken the drain snapshot. Release this exact
        // owner without returning the ticket or publishing a new session.
        // The catalog worker may already have issued a ticket for this claim.
        if self.is_leaving() {
            if let Some(cleanup) = owner_cleanup.as_mut() {
                cleanup.disarm();
            }
            self.enqueue_cleanup(claim.token).await;
            let _ = response.send(Err(RelayError::Shutdown));
            return;
        }
        if self.sessions.contains_key(&scope) {
            self.refuse_live_device(&scope, &spki);
            let token = claim.token;
            if let Some(cleanup) = owner_cleanup.as_mut() {
                cleanup.disarm();
            }
            self.enqueue_cleanup(token).await;
            let _ = response.send(Err(RelayError::OwnerBusy));
            return;
        }
        let user_sessions = self.active_sessions_for_user(&device_identity);
        if user_sessions >= self.options.limits.max_devices_per_user {
            let token = claim.token;
            if let Some(cleanup) = owner_cleanup.as_mut() {
                cleanup.disarm();
            }
            self.enqueue_cleanup(token).await;
            let _ = response.send(Err(RelayError::Overloaded(
                "per-user device capacity is exhausted",
            )));
            return;
        }
        let session_id = claim.token.session_id.clone();
        let key = SessionKey {
            tenant_id: device_identity.tenant_id,
            device_id,
            session_id: session_id.clone(),
            epoch: claim.token.epoch,
        };
        let welcome_message_id = wire::random_token();
        let cluster_profile = self.options.cluster.is_some();
        let catalog_required = cluster_profile && !self.local_tickets;
        if catalog_required && catalog_ticket.is_none() {
            let token = claim.token;
            if let Some(cleanup) = owner_cleanup.as_mut() {
                cleanup.disarm();
            }
            self.enqueue_cleanup(token).await;
            let _ = response.send(Err(RelayError::Catalog(
                "cluster attachment ticket was not issued".into(),
            )));
            return;
        }
        if !catalog_required && catalog_ticket.is_some() {
            let token = claim.token;
            if let Some(cleanup) = owner_cleanup.as_mut() {
                cleanup.disarm();
            }
            self.enqueue_cleanup(token).await;
            let _ = response.send(Err(RelayError::Config(
                "unexpected cluster attachment ticket".into(),
            )));
            return;
        }
        let ticket = catalog_ticket
            .as_ref()
            .map(|ticket| ticket.ticket.clone())
            .unwrap_or_else(wire::random_token);
        let advertises_principal_sessions_end = hello
            .features
            .iter()
            .any(|feature| feature == wire::PRINCIPAL_SESSIONS_END_FEATURE);
        let advertises_candidate_failure = hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE);
        let advertises_warm_candidate = hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_WARM_CANDIDATE_FEATURE);
        let idle_data_park = self.options.idle_data_park_seconds > 0
            && hello
                .features
                .iter()
                .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_FEATURE);
        let profile = if hello
            .features
            .iter()
            .any(|feature| feature == wire::ORDERED_ROTATION_FEATURE)
        {
            RuntimeProfile::M2
        } else {
            RuntimeProfile::M1
        };
        // The larger HTTP profile is an M2-only, two-sided opt-in.  In
        // particular, an M1 HELLO can never make the relay advertise an
        // extended capability even when the local deployment enables it.
        let selected_http_window = if profile.supports_rotation() {
            self.options.limits.http_window_kib.select(&hello.features)
        } else {
            tunnel_protocol::HttpWindow::Standard
        };
        let http_window_large_pool = profile.supports_rotation()
            && self.options.limits.http_window_large_pool
            && selected_http_window.large_pool_selected(&hello.features);
        let relay_interval_ms = self.options.rotation.interval_seconds.saturating_mul(1_000);
        let relay_handshake_ms = self
            .options
            .rotation
            .handshake_timeout_seconds
            .saturating_mul(1_000);
        let relay_overlap_ms = self.options.rotation.overlap_seconds.saturating_mul(1_000);
        let (rotation_interval_ms, handshake_timeout_ms, overlap_timeout_ms) =
            if profile.supports_rotation() {
                let requested = hello.rotation_policy.as_ref();
                (
                    requested
                        .map_or(relay_interval_ms, |policy| policy.interval_ms)
                        .min(relay_interval_ms),
                    requested
                        .map_or(relay_handshake_ms, |policy| policy.handshake_timeout_ms)
                        .min(relay_handshake_ms),
                    requested
                        .map_or(relay_overlap_ms, |policy| policy.overlap_timeout_ms)
                        .min(relay_overlap_ms),
                )
            } else {
                (relay_interval_ms, relay_handshake_ms, relay_overlap_ms)
            };
        let ticket_issued_at_wall = Utc::now();
        let ticket_expires_at_wall = catalog_ticket
            .as_ref()
            .map(|ticket| ticket.expires_at)
            .unwrap_or_else(|| {
                ticket_issued_at_wall
                    + ChronoDuration::from_std(wire::TICKET_TTL)
                        .unwrap_or_else(|_| ChronoDuration::seconds(10))
            });
        let ticket_locator_digest = catalog_ticket
            .as_ref()
            .map(|ticket| ticket.locator.digest.clone())
            .unwrap_or_default();
        let ticket_binding_digest = if catalog_ticket.is_some() {
            runtime::attachment_binding_digest(
                &claim.token,
                1,
                &data_connection_id,
                INITIAL_ATTACHMENT_PURPOSE,
            )
        } else {
            String::new()
        };
        self.tickets.insert(
            ticket.clone(),
            Ticket {
                value: ticket.clone(),
                tenant_id: device_identity.tenant_id,
                device_id,
                spki: spki.clone(),
                session_id: session_id.clone(),
                epoch: claim.token.epoch,
                generation: 1,
                welcome_message_id: welcome_message_id.clone(),
                connection_id: data_connection_id.clone(),
                issued_at_wall: ticket_issued_at_wall,
                expires_at_wall: ticket_expires_at_wall,
                expires_at: Instant::now() + wire::TICKET_TTL,
                phase: TicketPhase::Issued,
                owner: claim.token.clone(),
                kind: TicketKind::Initial,
                catalog_purpose: catalog_ticket
                    .as_ref()
                    .map(|_| INITIAL_ATTACHMENT_PURPOSE.to_owned())
                    .unwrap_or_default(),
                binding_digest: ticket_binding_digest,
                locator_digest: ticket_locator_digest,
                authority: if catalog_required {
                    TicketAuthority::Catalog
                } else {
                    TicketAuthority::Relay
                },
            },
        );
        let http_open_reservations = profile.supports_rotation()
            && self.options.limits.http_open_reservations
            && self.options.challenge_interval >= tunnel_protocol::http_open::MAX_LIFETIME
            && tunnel_protocol::http_open::advertised_once(
                &hello.features,
                tunnel_protocol::http_open::FEATURE,
            );
        let http_open_renew = http_open_reservations
            && self.options.limits.http_open_renew
            && tunnel_protocol::http_open::advertised_once(
                &hello.features,
                tunnel_protocol::http_open::RENEW_FEATURE,
            );
        let http_open_256 = http_open_reservations
            && self.options.limits.http_open_profile == crate::HttpOpenProfile::Small256
            && selected_http_window == tunnel_protocol::HttpWindow::MiB1
            && http_window_large_pool
            && tunnel_protocol::http_open::advertised_once(
                &hello.features,
                tunnel_protocol::http_open::PROFILE_256_FEATURE,
            )
            && tunnel_protocol::http_open::advertised_once(
                &hello.features,
                tunnel_protocol::ROTATION_ROSTER_256_FEATURE,
            );
        let http_open_uploads = http_open_256
            && tunnel_protocol::http_open::advertised_once(
                &hello.features,
                tunnel_protocol::http_open::UPLOAD_FEATURE,
            );
        let http_response_growth = http_open_256
            && tunnel_protocol::http_open::advertised_once(
                &hello.features,
                tunnel_protocol::HTTP_RESPONSE_GROWTH_FEATURE,
            );
        let http_reclaim = ReclaimWindow::negotiate(http_open_256, &hello.features);
        let http_body_zstd = crate::body_zstd::SessionOutcome::decide(
            profile.supports_rotation(),
            self.options.limits.http_body_zstd,
            &hello.features,
        );
        // A high-profile relay may still accept an old or incompatible exit.
        // Keep that session's queue shape and aggregate budget at the
        // historical bounds; only the two-sided small-256 selection pays for
        // the larger per-session queues. Extended-window-only sessions retain
        // their separately negotiated queue budget.
        let legacy_small_256_session =
            self.options.limits.max_streams_per_device > 64 && !http_open_256;
        let session_queue_messages = if legacy_small_256_session {
            self.options
                .limits
                .max_queue_messages
                .min(RelayLimits::default().max_queue_messages)
        } else {
            self.options.limits.max_queue_messages
        };
        let session_queue_bytes = if legacy_small_256_session && selected_http_window.is_standard()
        {
            self.options
                .limits
                .max_queue_bytes
                .min(RelayLimits::default().max_queue_bytes)
        } else {
            self.options.limits.max_queue_bytes
        };
        let (control_tx, rx) = mpsc::channel(session_queue_messages);
        let silence_check = SilenceCheck::default();
        let queue_budget = QueueBudget::new(session_queue_bytes);
        let welcome = match profile {
            RuntimeProfile::M1 => wire::welcome(
                &welcome_message_id,
                &hello.message_id,
                &session_id,
                claim.token.epoch,
                1,
                &data_connection_id,
                &ticket,
                cluster_profile,
            ),
            RuntimeProfile::M2 => wire::welcome_m2(wire::WelcomeM2Params {
                message_id: &welcome_message_id,
                reply_to: &hello.message_id,
                session_id: &session_id,
                epoch: claim.token.epoch,
                generation: 1,
                connection_id: &data_connection_id,
                ticket: &ticket,
                owner: &claim.token,
                rotation_interval_ms,
                handshake_timeout_ms,
                overlap_timeout_ms,
                owner_fencing: cluster_profile,
                candidate_failure_reports: advertises_candidate_failure,
                warm_candidate: advertises_warm_candidate,
                http_open_reservations,
                http_open_renew,
                http_open_256,
                http_open_uploads,
                http_open_reclaim: http_reclaim.enabled(),
                http_terminal_ack: http_reclaim.terminal_ack_enabled(),
                http_window_feature: selected_http_window.feature(),
                http_window_large_pool,
                http_response_growth,
                http_body_zstd: http_body_zstd.selected(),
                idle_data_park: idle_data_park && matches!(profile, RuntimeProfile::M2),
                http_window_framing: http_stream::HttpWindows::framing_selected(
                    http_open_256,
                    &hello.features,
                ),
            }),
        };
        let welcome = match wire::encode_control_message(&welcome) {
            Ok(value) => value,
            Err(error) => {
                let token = claim.token;
                if let Some(cleanup) = owner_cleanup.as_mut() {
                    cleanup.disarm();
                }
                self.enqueue_cleanup(token).await;
                let _ = response.send(Err(RelayError::Protocol(error.to_string())));
                return;
            }
        };
        let owner_fencing = if cluster_profile {
            // The owner fence's relative budget bounds only the one-time
            // OWNER_FENCE -> OWNER_FENCED handshake; dispatch is guarded by
            // the wall-clock checks `OWNER_LEASE_SAFETY_MARGIN` protects.
            let lease_budget = self
                .options
                .owner_lease
                .checked_sub(OWNER_LEASE_SAFETY_MARGIN)
                .unwrap_or_else(|| Duration::from_secs(1));
            let remaining_ms = lease_budget.as_millis().clamp(1, 20_000) as u64;
            let fence = match wire::owner_fence(
                &session_id,
                claim.token.epoch,
                &runtime::owner_id(&claim.token),
                remaining_ms,
            ) {
                ControlMessage::OwnerFence(fence) => fence,
                _ => unreachable!("owner_fence always returns OWNER_FENCE"),
            };
            let encoded =
                match wire::encode_control_message(&ControlMessage::OwnerFence(fence.clone())) {
                    Ok(encoded) => encoded,
                    Err(error) => {
                        let token = claim.token;
                        if let Some(cleanup) = owner_cleanup.as_mut() {
                            cleanup.disarm();
                        }
                        self.enqueue_cleanup(token).await;
                        let _ = response.send(Err(RelayError::Protocol(error.to_string())));
                        return;
                    }
                };
            if queue_control(&control_tx, &queue_budget, encoded).is_err() {
                let token = claim.token;
                if let Some(cleanup) = owner_cleanup.as_mut() {
                    cleanup.disarm();
                }
                self.enqueue_cleanup(token).await;
                let _ = response.send(Err(RelayError::Overloaded("control queue is full")));
                return;
            }
            OwnerFencing::AwaitingAck {
                fence,
                deadline: Instant::now() + Duration::from_millis(remaining_ms),
            }
        } else {
            OwnerFencing::NotRequired
        };
        let trace_tenant_id = device_identity.tenant_id;
        let trace_epoch = claim.token.epoch;
        let max_roster_entries = if http_open_256 {
            tunnel_protocol::MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES
        } else {
            tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES
        };
        let rotation = if profile.supports_rotation() {
            let mut protocol_config = match runtime::protocol_rotation_config_ms(
                rotation_interval_ms,
                handshake_timeout_ms,
                overlap_timeout_ms,
            ) {
                Ok(config) => config,
                Err(error) => {
                    let token = claim.token;
                    if let Some(cleanup) = owner_cleanup.as_mut() {
                        cleanup.disarm();
                    }
                    self.enqueue_cleanup(token).await;
                    let _ = response.send(Err(RelayError::Config(error.into())));
                    return;
                }
            };
            protocol_config.max_roster_entries = max_roster_entries;
            match RotationState::new(
                session_id.clone(),
                runtime::owner_id(&claim.token),
                claim.token.epoch,
                1,
                data_connection_id.clone(),
                protocol_config,
            ) {
                Ok(state) => Some(Box::new(RotationRuntime {
                    state,
                    max_roster_entries,
                    attempt: None,
                    attempt_deadline_ms: None,
                    snapshot_id: String::new(),
                    barrier_rx: None,
                    candidate: None,
                    old_connection_id: data_connection_id.clone(),
                    prepare_message_id: String::new(),
                    last_message_id: String::new(),
                    abort: crate::actor::AbortExchange::NotSent,
                    peer_message_id: String::new(),
                    quiesce_message_id: String::new(),
                    frozen_message_id: String::new(),
                    commit_message_id: String::new(),
                    retire_message_id: String::new(),
                    peer_pins: crate::actor::PeerPhasePins::default(),
                    tombstones: VecDeque::new(),
                    fences: crate::actor::RotationFences::default(),
                    replayed_frames: 0,
                    refused_control_bytes: None,
                    pending_ticket: None,
                    journal: ControlJournal::new(
                        tunnel_protocol::control_journal::MAX_JOURNAL_ENTRIES,
                        self.options.limits.max_queue_bytes.min(4 * 1024 * 1024),
                        monotonic_millis(),
                        monotonic_millis().saturating_add(overlap_timeout_ms),
                    )
                    .expect("validated rotation journal bounds"),
                    pending_recovery: None,
                    recovery: None,
                    completed_rotation_diagnostics: None,
                })),
                Err(error) => {
                    let token = claim.token;
                    if let Some(cleanup) = owner_cleanup.as_mut() {
                        cleanup.disarm();
                    }
                    self.enqueue_cleanup(token).await;
                    let _ = response.send(Err(RelayError::Config(error.to_string())));
                    return;
                }
            }
        } else {
            None
        };
        let last_rotation = rotation.as_ref().map_or_else(Instant::now, |rotation| {
            self.initial_last_rotation(&key, rotation.state.config().rotation_interval_ms)
        });
        let round_trip = Arc::new(crate::round_trip::RoundTrip::new());
        self.insert_session(
            scope,
            Box::new(DeviceSession {
                identity: device_identity,
                owner: claim.token,
                key: key.clone(),
                control_tx,
                silence_check: silence_check.clone(),
                active_carrier: None,
                told_ready: false,
                generation: 1,
                connection_id: data_connection_id.clone(),
                profile,
                owner_fencing,
                next_stream_id: 1,
                pending: IssuedMap::default(),
                unary_tombstones: IssuedMap::default(),
                connector_rejected_log: connector_rejected::RejectedLogWindow::default(),
                streams: IssuedMap::default(),
                ended: std::collections::BTreeSet::new(),
                owner_id: std::sync::OnceLock::new(),
                forgotten_stream_through: 0,
                late_resets: Default::default(),
                owner_forget_deadline: crate::actor::FailClosedDeadline::Idle,
                terminal_fin_failure_deadline: crate::actor::FailClosedDeadline::Idle,
                owed_acks: Default::default(),
                terminal_fin_failed_at: Default::default(),
                flow_control_owed_deadline: crate::actor::FailClosedDeadline::Idle,
                http_credit_waiting: VecDeque::new(),
                http_freeze_published: false,
                rotation,
                last_rotation,
                joined: Instant::now(),
                rotation_deferred_since: None,
                rotation_unready_since: None,
                rotations_completed: 0,
                total_replayed_frames: 0,
                last_activated_recovery_reason: None,
                queued_bytes: 0,
                queue_budget: queue_budget.clone(),
                settled: Default::default(),
                last_lease_renewal: Instant::now(),
                lease_maintenance: crate::actor::LeaseMaintenance::Idle,
                closed: false,
                end: Default::default(),
                principal_sessions_end: advertises_principal_sessions_end,
                http_windows: http_stream::HttpWindows::negotiate_configured_with_pool(
                    &queue_budget,
                    &hello.features,
                    selected_http_window,
                    http_window_large_pool,
                    http_open_256,
                ),
                http_retirement: None,
                http_response_growth,
                http_body_zstd: http_body_zstd.selected(),
                round_trip: round_trip.clone(),
                http_reclaim,
                http_openings: Reservations::negotiated_profile(
                    http_open_reservations,
                    if http_open_uploads {
                        tunnel_protocol::http_open::Profile::Small256Uploads
                    } else {
                        http_open_256.into()
                    },
                )
                .with_renewal(http_open_renew),
                max_roster_entries,
                // Only the M2 WELCOME lists the feature back.
                candidate_failure_reports: advertises_candidate_failure
                    && matches!(profile, RuntimeProfile::M2),
                freeze_timing: FreezeTiming::default(),
                warm: warm::SessionWarm::new(
                    advertises_warm_candidate && matches!(profile, RuntimeProfile::M2),
                ),
                idle_park: idle_park::SessionPark::selected(
                    idle_data_park && matches!(profile, RuntimeProfile::M2),
                ),
            }),
        );
        // The session now owns this exact token.  Its close path performs the
        // only subsequent release, so the registration guard must not enqueue
        // a duplicate cleanup when it is dropped.
        if let Some(cleanup) = owner_cleanup.as_mut() {
            cleanup.disarm();
        }
        tracing::info!(
            tenant_id = %trace_tenant_id,
            device_id = %device_id,
            session_id = %session_id,
            epoch = trace_epoch,
            phase = "session_admitted",
        );
        self.http_forward_diagnostics
            .body_zstd()
            .session(http_body_zstd, &key);
        let registration = ControlRegistration {
            silence_check,
            key,
            welcome,
            rx,
            max_roster_entries,
            round_trip,
            place: None,
        };
        self.send_control_registration(response, registration).await;
    }

    /// Never begin consuming an attachment ticket while an idle identity
    /// check blocks that exact session. Recheck at installation too, as
    /// the catalog response can cross a maintenance result.
    pub(super) fn attachment_ready(&self, ticket: &Ticket) -> bool {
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

    pub(super) fn begin_attach_data(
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
        if self.local_tickets && !ticket.is_catalog_backed() {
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

    pub(super) fn begin_attach_forwarded_data(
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
    pub(super) fn check_ticket(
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
    pub(super) async fn end_session_left_without_data(&mut self, refused: Option<Ticket>) {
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
    pub(super) async fn finish_attach_data(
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

    pub(super) async fn send_control_registration(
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

    pub(super) async fn send_data_registration(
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

    pub(super) fn attach_data_verified(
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
        queue_control(&session.control_tx, &session.queue_budget, ready)
            .map_err(|_| RelayError::Overloaded("control queue is full"))?;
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
                if let Some(rotation) = session.rotation.as_mut() {
                    let _ = rotation
                        .state
                        .adopt_parked_wake(ticket.generation, ticket.connection_id.clone());
                }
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
        let operation_id = Uuid::new_v4().to_string();
        let queued_len = body.len();
        let digest = self.grant_digests.permission(&grant);
        let service_name = service_id.to_string();
        let open = wire::open(wire::OpenRequest {
            session_id: &session.key.session_id,
            epoch: session.key.epoch,
            stream_id,
            operation_id: &operation_id,
            service_id: &service_name,
            body_len: body.len(),
            grant_revision: grant.revision,
            digest,
            operation: "echo",
            fs_capabilities: None,
            http_pool_scope: None,
        });
        let forget = UnaryForgetIdentity {
            open_message_id: open.message_id.clone(),
            body_len: body.len() as u64,
            initial_send_window: open.initial_send_window,
            initial_receive_window: open.initial_receive_window,
            peer_acked: 0,
            response_sequence: 0,
        };
        let open = match wire::encode_control_message(&ControlMessage::Open(open)) {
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
                operation_id: operation_id.clone(),
                forget,
                send_sequence: sequence,
                response,
                response_sequence: 0,
                response_body: Vec::new(),
                challenge_id: None,
                consumer,
                service_id,
                grant,
                consumer_expires_at,
                body,
                created_at: Instant::now(),
                exchange: UnaryExchange::AwaitingChallenge,
                connector: UnaryConnector::NotAdmitted,
            },
        );
        session.queued_bytes = session.queued_bytes.saturating_add(queued_len);
        if queue_control(&session.control_tx, &session.queue_budget, open).is_err() {
            if let Some(pending) = session.pending.remove(&stream_id) {
                release_pending_budget(session, &pending);
                let _ = pending.response.send(EchoOutcome::Failure {
                    code: "CONTROL_UNAVAILABLE",
                    execution: "not_dispatched",
                });
            }
            return freeze_hold::Admission::Refused;
        }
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
            && !crate::is_public_edge(&consumer);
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
        let service_name = service_id.to_string();
        let digest = self.grant_digests.permission(&grant).to_owned();
        let operation = if fs {
            FS_STREAM_OPERATION
        } else if http {
            HTTP_FORWARD_STREAM_OPERATION
        } else {
            "echo_stream"
        };
        let http_pool_scope = (operation == HTTP_FORWARD_STREAM_OPERATION).then(|| {
            let key = &session.key;
            self.grant_digests
                .pool_scope(&grant, &key.session_id, key.epoch)
        });
        let mut open = wire::open(wire::OpenRequest {
            session_id: &session.key.session_id,
            epoch: session.key.epoch,
            stream_id,
            operation_id: &operation_id,
            service_id: &service_name,
            body_len: 0,
            grant_revision: grant.revision,
            digest: &digest,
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
                &digest,
                grant.revision,
                &mut self.http_maintenance.warm_exits,
            )
        } else {
            None
        };
        let open_message_id = open.message_id.clone();
        let send_window = open.initial_receive_window;
        let receive_window = open.initial_send_window;
        let open = match wire::encode_control_message(&ControlMessage::Open(open)) {
            Ok(value) => value,
            Err(_) => {
                let _ = response.send(Err(RelayError::Protocol(
                    "stream OPEN exceeds the control bound".into(),
                )));
                return freeze_hold::Admission::Refused;
            }
        };
        if queue_control(&session.control_tx, &session.queue_budget, open).is_err() {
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
        let admission_lease = CancellationToken::new();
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
                open_message_id,
                operation_id: operation_id.clone(),
                request_id,
                service_id,
                consumer,
                grant,
                sequence,
                response_bytes: Vec::new(),
                response_records: VecDeque::new(),
                orphaned_response_records: 0,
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
                pending_records: VecDeque::new(),
                pending_record_bytes: 0,
                budget_bytes: 0,
                terminal: false,
                pending_terminal: None,
                terminal_fin_failure: false,
                clean_close: CleanCloseRefresh::Open,
                admission: StreamAdmission::OpenPending,
                credit_held: false,
                closed: closed.clone(),
                admission_lease: admission_lease.clone(),
                admission_deadline,
                authorization_failure_code: None,
                http: http_state,
                open_refusal: Arc::clone(&open_refusal),
            }),
        );
        let registration = ConsumerStreamRegistration {
            key: registration_key.clone(),
            stream_id,
            operation_id: operation_id.clone(),
            closed,
            admission_lease,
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
        if let Some(discarded) = stream.http.as_mut().map(HttpStreamState::release) {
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
        for (_, waiter) in stream.pending_records.drain(..) {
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
        for waiter in stream.response_records.drain(..) {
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
            .as_ref()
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
            || !stream
                .sequence
                .ready_frames(Direction::ConnectorToRelay)
                .is_empty()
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
                .as_ref()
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

    /// Start one absolute fail-closed window for a terminal FIN publication
    /// failure. This debt is deliberately separate from owner FORGET queue
    /// debt: an unrelated FORGET may complete and clear its own deadline
    /// while the failed-FIN tombstone remains impossible to compact.
    /// Record the exact stream together with its deadline. A carrier can
    /// disappear between the last DATA and the close command, before the
    /// session knows it needs recovery. Retries keep the first timestamp.
    pub(super) fn mark_terminal_fin_failure(&mut self, key: &SessionKey, stream_id: u64) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let Some(stream) = session.streams.get_mut(&stream_id) else {
            return;
        };
        stream.terminal_fin_failure = true;
        let first = *session
            .terminal_fin_failed_at
            .entry(stream_id)
            .or_insert_with(Instant::now);
        session
            .terminal_fin_failure_deadline
            .arm_once(|| first + OWNER_FORGET_FAILURE_TIMEOUT);
    }

    /// A successful terminal or a FORGET ends only that stream's wait.
    /// Keep every remaining deadline anchored to its own first refusal.
    pub(super) fn retire_terminal_fin_failure(session: &mut DeviceSession, stream_id: u64) {
        if session.terminal_fin_failed_at.remove(&stream_id).is_some() {
            let next = session
                .terminal_fin_failed_at
                .values()
                .min()
                .map(|first| *first + OWNER_FORGET_FAILURE_TIMEOUT);
            session.terminal_fin_failure_deadline.set(next);
        }
    }

    /// The socket reader and the actor use a FIFO. A final inbound frame
    /// can be ahead of its DisconnectData even though the writer has already
    /// stopped. Only a retained stream on this precise active writer can
    /// defer its receive controls to recovery. Neither a vanished receiver
    /// nor an old or candidate registration is evidence of that handoff.
    pub(super) fn disconnect_pending(
        &self,
        key: &SessionKey,
        stream_id: u64,
        tx: &mpsc::Sender<DataOutbound>,
    ) -> bool {
        self.session_for(key).is_some_and(|session| {
            session.active_disconnect_pending()
                && session.streams.contains_key(&stream_id)
                && session
                    .data_tx()
                    .is_some_and(|active| active.same_channel(tx))
        })
    }

    /// Queue a relay ACK on the carrier the acknowledged frame arrived on, or
    /// owe it when that live carrier refuses it for backpressure (task row
    /// M6-C160).
    ///
    /// Before this, an ACK refused because the carrier's bounded channel was
    /// momentarily full ended the whole device session as
    /// `FLOW_CONTROL_UNDELIVERABLE` (M4-37), so consumer load alone -- MCP
    /// `tools/call` at 32 closed-loop workers on hosted Linux -- took every
    /// user of the device offline.  An ACK is cumulative, so owing it is
    /// latency, not loss: it is retried before the next ACK and on every
    /// tick, and the session is fenced only if the carrier takes none of the
    /// owed ACKs for `OWNER_FORGET_FAILURE_TIMEOUT`. A disconnecting M2
    /// writer can no longer deliver the ACK. Recovery uses the retained
    /// receive cursor. An unexplained writer loss still fences the session.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn queue_ack_or_owe(
        &mut self,
        key: &SessionKey,
        data_tx: &mpsc::Sender<DataOutbound>,
        budget: &QueueBudget,
        bytes: Vec<u8>,
        generation: u64,
        stream_id: u64,
        sequence: u64,
    ) -> Result<(), &'static str> {
        self.retry_owed_acks(key);
        match queue_flow_control(data_tx, budget, bytes) {
            Ok(()) => {
                // A later cumulative ACK for the stream supersedes the owed
                // one, whichever carrier took it (review of #199).
                if let Some(session) = self.session_mut(key)
                    && session
                        .owed_acks
                        .get(&stream_id)
                        .is_some_and(|owed| owed.sequence <= sequence)
                {
                    session.owed_acks.remove(&stream_id);
                    if session.owed_acks.is_empty() {
                        session.flow_control_owed_deadline.clear();
                    }
                }
                Ok(())
            }
            Err(QueueRefusal::Closed) if !self.disconnect_pending(key, stream_id, data_tx) => {
                Err(QueueRefusal::Closed.flow_control_close_reason())
            }
            Err(QueueRefusal::Budget | QueueRefusal::Full | QueueRefusal::Closed) => {
                let limit = self.owed_ack_limit(key);
                let Some(session) = self.session_mut(key) else {
                    return Ok(());
                };
                if !session.owed_acks.contains_key(&stream_id) && session.owed_acks.len() >= limit {
                    return Err(FLOW_CONTROL_OWED_LIMIT);
                }
                let owed = session.owed_acks.entry(stream_id).or_insert(OwedAck {
                    tx: data_tx.clone(),
                    generation,
                    sequence,
                });
                if owed.tx.same_channel(data_tx) {
                    owed.sequence = owed.sequence.max(sequence);
                } else {
                    *owed = OwedAck {
                        tx: data_tx.clone(),
                        generation,
                        sequence,
                    };
                }
                session
                    .flow_control_owed_deadline
                    .arm_once(|| Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT);
                Ok(())
            }
        }
    }

    /// Hard bound on the ACKs one session may owe at once (review of #199).
    ///
    /// Every owed entry names a stream the session retains (`prune_owed_acks`
    /// keeps nothing else, and a stream with an owed ACK is not forgotten),
    /// so the table cannot exceed what one session can retain:
    ///
    /// * `streams`: `open_echo_stream_inner` refuses an OPEN once
    ///   `streams.len() >= max_streams_per_device × RETAINED_ECHO_STREAM_FACTOR`,
    ///   and that is the only insertion outside tests;
    /// * `pending` plus `unary_tombstones`: a unary echo is refused once
    ///   `pending.len() + unary_tombstones.len() >=
    ///   max(max_streams_per_device, 1) × RETAINED_ECHO_STREAM_FACTOR`, and a
    ///   tombstone is only ever made from a removed `pending` entry, so the
    ///   sum never grows past the admission bound (`max_pending_operations`
    ///   bounds `pending` alone and is already inside it).
    ///
    /// The limit is the sum of the two bounds, 256 at the defaults, so a
    /// healthy session can never reach it; reaching it means the invariant
    /// broke, and the session is fenced `FLOW_CONTROL_OWED_LIMIT` instead of
    /// growing the table.
    pub(super) fn owed_ack_limit(&self, key: &SessionKey) -> usize {
        let configured = self.options.limits.max_streams_per_device;
        let stream_limit = self.session_for(key).map_or(configured.min(64), |session| {
            Self::stream_limit_for_session(configured, session, true)
        });
        stream_limit
            .max(1)
            .saturating_mul(RETAINED_ECHO_STREAM_FACTOR)
            .saturating_mul(2)
    }

    /// Drop owed ACKs whose stream the session no longer retains: the
    /// connector ignores a late ACK for a stream it has forgotten, so owing
    /// one is pointless and would keep the table and its deadline alive.
    pub(super) fn prune_owed_acks(session: &mut DeviceSession) {
        // Membership only: `forgotten_stream_through` is a high-water mark
        // and echoes finish out of order, so a stream below it may still be
        // retained and still need its ACK (second review of #199).

        let DeviceSession {
            owed_acks,
            streams,
            pending,
            unary_tombstones,
            ..
        } = session;
        owed_acks.retain(|stream_id, _| {
            streams.contains_key(stream_id)
                || pending.contains_key(stream_id)
                || unary_tombstones.contains_key(stream_id)
        });
        if session.owed_acks.is_empty() {
            session.flow_control_owed_deadline.clear();
        }
    }

    /// A drain proves receipt of sequenced frames. The old writer can still
    /// lose ACKs and WINDOW_UPDATEs queued after its barrier. Repeat both on
    /// the new carrier so a sender can free replay space and reuse credit
    /// without waiting for another request (M6-C443, M6-C445).
    pub(super) fn prepare_receive_controls_on_commit(session: &mut DeviceSession) {
        let Some(tx) = session.data_tx().cloned() else {
            return;
        };
        Self::prune_owed_acks(session);
        let generation = session.generation;
        for owed in session.owed_acks.values_mut() {
            owed.tx = tx.clone();
            owed.generation = generation;
        }

        // At most one entry per retained stream, within owed_ack_limit().
        // Use the live contiguous cursor. A frame on the new generation
        // may already have overtaken COMMITTED on the control socket.
        let mut reissue = |stream_id, sequence| {
            if sequence == 0 {
                return;
            }
            session
                .owed_acks
                .entry(stream_id)
                .and_modify(|owed| owed.sequence = owed.sequence.max(sequence))
                .or_insert_with(|| OwedAck {
                    tx: tx.clone(),
                    generation,
                    sequence,
                });
        };
        for (&id, stream) in &mut session.streams {
            let incoming = stream.sequence.direction(Direction::ConnectorToRelay);
            reissue(id, incoming.recv_contiguous());
            if !stream.terminal && incoming.received_bytes() > 0 {
                stream.credit_reissue_pending = true;
            }
        }
        for (&id, pending) in &session.pending {
            reissue(id, pending.response_sequence);
        }
        for (&id, tombstone) in &session.unary_tombstones {
            reissue(id, tombstone.fence_sequence(Direction::ConnectorToRelay));
        }
        if !session.owed_acks.is_empty() {
            session
                .flow_control_owed_deadline
                .arm_once(|| Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT);
        }
    }

    /// Acknowledge the RESETs of forgotten streams that `late_resets` was
    /// waiting for.  What the active carrier refuses stays owed: the next
    /// ACK, a new carrier or the tick tries again until it expires.  Unlike
    /// `owed_acks` it never ends the session, which is the device's to do.
    pub(super) fn answer_late_resets(&mut self, key: &SessionKey) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        session.late_resets.expire(Instant::now());
        let mut answered = 0u64;
        while let Some((stream_id, sequence)) = session.late_resets.owed() {
            let queued = session.data_tx().is_some_and(|tx| {
                Frame::ack(key.epoch, session.generation, stream_id, sequence)
                    .encode()
                    .is_ok_and(|bytes| queue_flow_control(tx, &session.queue_budget, bytes).is_ok())
            });
            if !queued {
                break;
            }
            session.late_resets.acknowledged(stream_id);
            answered += 1;
            tracing::debug!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stream_id,
                stage = "m2_late_reset",
            );
        }
        if answered > 0 {
            self.http_forward_diagnostics.record_late_resets(answered);
        }
    }

    /// Put the ACKs this session owes back on their carriers, in stream
    /// order (task row M6-C160).  A carrier that is full is skipped for the
    /// rest of this pass, so one full carrier never holds back another's
    /// ACKs; a spent session budget stops the pass.  An ACK whose carrier is
    /// gone is dropped: carrier loss is detected and recovered on its own
    /// path, and unacknowledged frames replay.  Progress moves the
    /// fail-closed deadline forward; nothing owed clears it.
    pub(super) fn retry_owed_acks(&mut self, key: &SessionKey) {
        self.answer_late_resets(key);
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if session.owed_acks.is_empty() {
            session.flow_control_owed_deadline.clear();
            return;
        }
        let epoch = session.key.epoch;
        let budget = session.queue_budget.clone();
        let mut progressed = false;
        let mut full: Vec<mpsc::Sender<DataOutbound>> = Vec::new();
        let stream_ids = session.owed_acks.keys().copied().collect::<Vec<_>>();
        for stream_id in stream_ids {
            let Some(owed) = session.owed_acks.get(&stream_id).cloned() else {
                continue;
            };
            if full.iter().any(|tx| tx.same_channel(&owed.tx)) {
                continue;
            }
            let Ok(bytes) = Frame::ack(epoch, owed.generation, stream_id, owed.sequence).encode()
            else {
                session.owed_acks.remove(&stream_id);
                continue;
            };
            match queue_flow_control(&owed.tx, &budget, bytes) {
                Ok(()) => {
                    session.owed_acks.remove(&stream_id);
                    progressed = true;
                }
                Err(QueueRefusal::Closed) => {
                    session.owed_acks.remove(&stream_id);
                }
                Err(QueueRefusal::Full) => full.push(owed.tx.clone()),
                Err(QueueRefusal::Budget) => break,
            }
        }
        if session.owed_acks.is_empty() {
            session.flow_control_owed_deadline.clear();
        } else if progressed {
            session
                .flow_control_owed_deadline
                .set(Some(Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT));
        }
    }

    /// Publish staged owner FORGETs and newly eligible terminal tombstones.
    /// Queueing and state removal are one actor-thread transaction: a full or
    /// closed control queue leaves both the stable pending identity and the
    /// stream budget/tombstone intact for the next tick. The same FIFO is used
    /// by QUIESCE, so successful FORGETs precede the next immutable roster.
    pub(super) fn flush_owner_stream_forgets(&mut self, key: &SessionKey) -> bool {
        let Some(session) = self.session_for(key) else {
            self.owner_forgets.remove(key);
            return true;
        };

        // FORGET is serialized with QUIESCE: an entry leaves a snapshot only
        // when its FORGET precedes QUIESCE (docs/protocol.md RESET/terminal
        // paragraph).  While the immutable roster is frozen
        // (QUIESCE..COMMITTED/ABORTED, and recovery), publishing a FORGET would
        // remove a roster entry mid-attempt and fail the pure machine's
        // roster-equality check; keep every staged FORGET pending — including a
        // REJECTED-open reclamation — until the attempt releases the roster.
        // `begin_rotation_quiesce` flushes while still `Preparing`, before this
        // guard engages, preserving the pre-QUIESCE serialization.
        // Data loss freezes writes immediately, before the first recovery
        // roster exists. Only an exact OPEN refusal can leave in that gap.
        // Its no-stream FORGET must precede RECOVERY_BEGIN even if the
        // owner already emitted optimistic HTTP frames on the lost carrier.
        let settling_opens = session.settling_opens();
        if !settling_opens && Self::rotation_frozen(session) {
            return true;
        }

        let candidates = if settling_opens {
            Vec::new()
        } else {
            debug_assert!(
                session
                    .streams
                    .iter()
                    .all(|(id, stream)| !stream.terminal || session.ended.contains(id)),
                "an ended stream is not listed"
            );
            session
                .ended
                .iter()
                .filter_map(|id| session.streams.get_key_value(id))
                .filter(|(stream_id, _)| {
                    !self
                        .owner_forgets
                        .get(key)
                        .is_some_and(|pending| pending.contains_key(stream_id))
                })
                .filter_map(|(stream_id, stream)| {
                    Self::owner_stream_forget_state(session, stream)
                        .map(|final_state| (*stream_id, stream.operation_id.clone(), final_state))
                })
                // Finished unary echoes (M7-C92), each once its own
                // terminal proof is complete.  The rotation freeze guard
                // above already covers them.
                .chain(
                    session
                        .unary_tombstones
                        .iter()
                        .filter(|(stream_id, _)| {
                            !self
                                .owner_forgets
                                .get(key)
                                .is_some_and(|pending| pending.contains_key(stream_id))
                        })
                        .filter_map(|(stream_id, tombstone)| {
                            Self::unary_forget_state(session, *stream_id, tombstone).map(
                                |final_state| {
                                    (*stream_id, tombstone.operation_id.clone(), final_state)
                                },
                            )
                        }),
                )
                // The connector's FORGET proof needs this relay's final
                // ACK; a stream whose ACK is still owed is not yet
                // forgettable, so an owed ACK is never dropped by its own
                // FORGET (review of #199).
                .filter(|(stream_id, _, _)| !session.owed_acks.contains_key(stream_id))
                .collect::<Vec<_>>()
        };
        for (stream_id, operation_id, final_state) in candidates {
            let staged = self.stage_owner_stream_forget(
                key,
                stream_id,
                &operation_id,
                Direction::RelayToConnector,
                final_state,
            );
            if !staged {
                self.arm_owner_forget_deadline(key);
            }
        }

        let stream_ids = self
            .owner_forgets
            .get(key)
            .map(|pending| pending.keys().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        for stream_id in stream_ids {
            // A terminal stream may receive a final ACK/window update while
            // its control queue entry waits for capacity. Refresh the cursor
            // evidence under the same stable message ID; never publish a
            // stale final state. Rejected OPEN tombstones intentionally have
            // no live sequence terminal and keep their no-stream evidence.
            let mut terminal_ack = None;
            let is_rejected_open = self
                .session_for(key)
                .and_then(|session| session.streams.get(&stream_id))
                .is_some_and(|stream| {
                    stream.admission.open_pending()
                        && (!settling_opens || stream.open_refusal.get().is_some())
                });
            if settling_opens && !is_rejected_open {
                continue;
            }
            let unary_state = self.session_for(key).and_then(|session| {
                session
                    .unary_tombstones
                    .get(&stream_id)
                    .map(|tombstone| Self::unary_forget_state(session, stream_id, tombstone))
            });
            if let Some(unary_state) = unary_state {
                // Refreshed under the stream rule: the ACK cursor only grows,
                // and a rotation phase that forbids reclamation withholds the
                // proof exactly as it does for a stream.
                let Some(current_state) = unary_state else {
                    self.arm_owner_forget_deadline(key);
                    return false;
                };
                if let Some(pending) = self
                    .owner_forgets
                    .get_mut(key)
                    .and_then(|pending| pending.get_mut(&stream_id))
                {
                    pending.final_state = current_state;
                }
            } else if !is_rejected_open {
                let Some((current_state, current_terminal_ack)) =
                    self.session_for(key).and_then(|session| {
                        session.streams.get(&stream_id).and_then(|stream| {
                            Self::owner_forget_state_and_http_terminal_ack(session, stream)
                        })
                    })
                else {
                    self.arm_owner_forget_deadline(key);
                    return false;
                };
                terminal_ack = current_terminal_ack;
                if let Some(pending) = self
                    .owner_forgets
                    .get_mut(key)
                    .and_then(|pending| pending.get_mut(&stream_id))
                {
                    pending.final_state = current_state;
                }
            }
            let Some(pending) = self
                .owner_forgets
                .get(key)
                .and_then(|pending| pending.get(&stream_id))
                .cloned()
            else {
                continue;
            };
            let forget = tunnel_protocol::rotation_control::StreamForget {
                message_id: pending.message_id.clone(),
                reply_to: String::new(),
                session_id: key.session_id.clone(),
                epoch: key.epoch,
                stream_id,
                operation_id: pending.operation_id.clone(),
                direction: pending.direction,
                final_state: pending.final_state.clone(),
            };
            // The terminal ACK is a compatibility-preserving nested
            // extension. It came from the same live proof refresh as the
            // ordinary final state; rejected and unary entries never assign it.
            let message = if let Some(ack) = terminal_ack {
                ControlMessage::HttpStreamForget(tunnel_protocol::HttpStreamForget { forget, ack })
            } else {
                ControlMessage::StreamForget(forget)
            };
            let Ok(encoded) = wire::encode_control_message(&message) else {
                // Encoding failure is also a failed critical publication: do
                // not allow QUIESCE to overtake the retained identity.
                self.arm_owner_forget_deadline(key);
                return false;
            };
            let queued = self.session_for(key).is_some_and(|session| {
                queue_control(&session.control_tx, &session.queue_budget, encoded).is_ok()
            });
            if !queued {
                // Keep this exact message ID and tombstone for a later
                // bounded retry; never synthesize a replacement or evict it.
                self.arm_owner_forget_deadline(key);
                return false;
            }

            let mut owner_record = None;
            let mut forget_record = None;
            let mut forward_finished = false;
            let removed = if let Some(session) = self.session_mut(key) {
                let matches = session
                    .streams
                    .get(&stream_id)
                    .is_some_and(|stream| stream.operation_id == pending.operation_id);
                let unary_matches = session
                    .unary_tombstones
                    .get(&stream_id)
                    .is_some_and(|tombstone| tombstone.operation_id == pending.operation_id);
                if unary_matches {
                    // The FORGET is queued: the owner can never retry this
                    // OPEN, and nothing else references the tombstone.
                    session.unary_tombstones.remove(&stream_id);
                    session.owed_acks.remove(&stream_id);
                    session.forgotten_stream_through =
                        session.forgotten_stream_through.max(stream_id);
                    true
                } else if !matches {
                    false
                } else if let Some(mut stream) = session.streams.remove(&stream_id) {
                    session.ended.remove(&stream_id);
                    // The correlated FORGET is queued. On negotiated sessions
                    // the exit may still be waiting on a final data ACK.
                    if !is_rejected_open
                        && stream
                            .http
                            .as_ref()
                            .is_some_and(|http| http.is_http_forward())
                    {
                        session.http_reclaim.retire(stream_id);
                        forward_finished = true;
                    }
                    if !session.http_reclaim.full(session.streams.len()) {
                        session.wake_http_admission();
                    }
                    // A connector RESET can make an HTTP stream reclaimable
                    // before its relay task closes it; its bounded record
                    // is still taken exactly once.
                    owner_record = Self::http_owner_record(&mut stream);
                    forget_record = Self::http_forget_record(&stream);
                    let received = stream.sequence.direction(Direction::ConnectorToRelay);
                    if received.receive_terminal() == Some(Terminal::Fin)
                        && matches!(
                            stream
                                .sequence
                                .direction(Direction::RelayToConnector)
                                .send_terminal(),
                            Some(Terminal::Reset(_))
                        )
                    {
                        session.late_resets.expect(
                            stream_id,
                            received.recv_contiguous(),
                            Instant::now(),
                        );
                    }
                    Self::release_echo_stream_state(&mut stream, &session.queue_budget, true);
                    Self::retire_terminal_fin_failure(session, stream_id);
                    session.http_credit_waiting.retain(|&id| id != stream_id);
                    session.owed_acks.remove(&stream_id);
                    session.forgotten_stream_through =
                        session.forgotten_stream_through.max(stream_id);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if let Some(record) = owner_record {
                self.http_owner_records.stream(record);
            }
            if let Some(record) = forget_record {
                self.http_owner_records.forget(record);
            }
            if forward_finished && self.is_leaving() {
                self.prepare_exit_after_transfer(key, stream_id);
            }
            if !removed {
                // A sent FORGET must never remove a different operation.
                self.arm_owner_forget_deadline(key);
                return false;
            }
            let pending_empty = self.owner_forgets.get_mut(key).is_some_and(|pending| {
                pending.remove(&stream_id);
                pending.is_empty()
            });
            if pending_empty {
                self.owner_forgets.remove(key);
                if let Some(session) = self.session_mut(key) {
                    session.owner_forget_deadline.clear();
                }
            }
        }
        true
    }

    /// True while the relay->connector sequenced-frame writer is frozen at its
    /// immutable rotation fence and new stream admission is paused.  Per
    /// docs/protocol.md "Rotation state machine", the `Quiescing`, `Draining`,
    /// `Committing` and `Aborting` rows freeze both old sequenced-frame writers
    /// and new OPEN admission; the old writer stays frozen until the candidate
    /// is activated by COMMITTED (phase advances to `Retiring`) or the old
    /// carrier resumes after the final ABORTED is queued (phase `Active`, and
    /// nothing owed).
    /// The "Recovery control handshake" freezes admission and application
    /// writes the same way for the duration of `Recovering`.  DATA/FIN/RESET
    /// are held in the bounded per-stream FIFO while this holds; ACKs, window
    /// updates, heartbeats and rotation control remain responsive.
    /// The snapshot ID of the rotation attempt whose writer is frozen, if
    /// any: the roster a unary echo leaving `pending` now belongs to.
    pub(super) fn frozen_snapshot_id(session: &DeviceSession) -> Option<String> {
        if !Self::rotation_frozen(session) {
            return None;
        }
        session
            .rotation
            .as_ref()
            .map(|rotation| rotation.snapshot_id.clone())
            .filter(|snapshot_id| !snapshot_id.is_empty())
    }

    /// Whether the session's expired terminal-FIN window waits for a
    /// running retained-recovery episode (E1-33).
    ///
    /// Only when every stream whose FIN could not be published has that
    /// terminal retained for the successor carrier: the frozen writer cannot
    /// publish it before the episode ends, and the successor will.  A
    /// terminal that was refused and dropped (a queue-exhausted refusal on
    /// a live carrier) is owed to nobody, so its window keeps its own time
    /// and closes the session during the episode as before.
    ///
    /// The wait has an absolute bound: the armed deadline plus one recovery
    /// timeout.  One episode that began before the window ran out fits
    /// inside it whenever it began; back-to-back episodes do not extend it,
    /// so a session that keeps losing each successor before its retained
    /// terminal is published still closes `TERMINAL_FIN_TIMEOUT` then.
    pub(super) fn terminal_fin_window_waits_for_recovery(
        session: &DeviceSession,
        now: Instant,
    ) -> bool {
        let Some(rotation) = session.rotation.as_ref() else {
            return false;
        };
        if rotation.state.phase() != RotationPhase::Recovering {
            return false;
        }
        let bound = Duration::from_millis(rotation.state.config().recovery_timeout_ms);
        if session
            .terminal_fin_failure_deadline
            .expired_past(now, bound)
        {
            return false;
        }
        let mut failing = session
            .streams
            .values()
            .filter(|stream| stream.terminal_fin_failure)
            .peekable();
        failing.peek().is_some() && failing.all(|stream| stream.pending_terminal.is_some())
    }

    /// Whether the session can take no OPEN now, apart from a rotation.
    pub(super) fn owner_not_ready(session: &DeviceSession) -> bool {
        !session
            .active_carrier
            .as_ref()
            .is_some_and(DataCarrier::accepts_open)
            || session.owner_fencing.is_awaiting_ack()
            || session.lease_maintenance.blocks_admission()
    }

    pub(super) fn rotation_frozen(session: &DeviceSession) -> bool {
        session.rotation.as_ref().is_some_and(|rotation| {
            matches!(
                rotation.state.phase(),
                RotationPhase::Quiescing
                    | RotationPhase::Draining
                    | RotationPhase::Committing
                    | RotationPhase::Aborting
                    | RotationPhase::Recovering
            ) || rotation.owes_final_aborted()
        })
    }

    /// Whether the exact owner selected for an active-active HTTP group still
    /// has a usable local M2 session.  This is deliberately a pure read: the
    /// final HTTP admission repeats its own authorization, stream, rotation
    /// and queue checks after this hint, so this method grants no permission
    /// and reserves no state.
    pub(super) fn http_group_availability(&self, owner: &OwnerToken) -> HttpGroupAvailability {
        if self.node_fence.is_fenced() {
            return HttpGroupAvailability::Offline;
        }
        let scope = DeviceScope::new(owner.tenant_id, owner.device_id);
        let Some(session) = self.sessions.get(&scope) else {
            return HttpGroupAvailability::Offline;
        };
        if session.closed
            || session.key.tenant_id != owner.tenant_id
            || session.key.device_id != owner.device_id
            || session.identity.tenant_id != owner.tenant_id
            || session.identity.device_id != owner.device_id
            || !session.owner.eq(owner)
            || !session.profile.supports_rotation()
            || !session.owner_fencing.is_settled()
            || session.lease_maintenance.blocks_admission()
            || session.last_lease_renewal.elapsed() >= self.options.owner_lease
            || session.control_tx.is_closed()
        {
            return HttpGroupAvailability::Offline;
        }
        let Some(carrier) = session.active_carrier.as_ref() else {
            if session.idle_park.parked_or_waking() {
                return HttpGroupAvailability::Ready;
            }
            return HttpGroupAvailability::Offline;
        };
        if !carrier.accepts_open_for(session) {
            return HttpGroupAvailability::Offline;
        }
        // A retained recovery freezes admission until a successor carrier is
        // activated.  Treat even a stalled/incomplete recovery as unavailable
        // so group selection cannot send work into a session that cannot
        // admit it now.
        if session.rotation.as_ref().is_some_and(|rotation| {
            rotation.recovery.is_some() || rotation.state.phase() == RotationPhase::Recovering
        }) {
            return HttpGroupAvailability::Offline;
        }
        if session.http_reclaim.full(session.streams.len()) {
            return HttpGroupAvailability::ProxyHold;
        }
        match (
            Self::rotation_frozen(session),
            self.busy_proxy_hold_cap(session).is_some(),
        ) {
            (false, _) => HttpGroupAvailability::Ready,
            (true, true) => HttpGroupAvailability::ProxyHold,
            (true, false) => HttpGroupAvailability::ScheduledFreeze,
        }
    }

    /// Build, sequence and queue one relay->connector terminal frame on the
    /// session's current data carrier.  Returns false only on a genuine
    /// publication failure (no writable carrier or a rejected writer queue);
    /// the sequence cursor is committed on the stream only after the encoded
    /// frame is accepted, so a full writer never leaves a phantom terminal.
    /// An already-terminal send direction is treated as done.
    pub(super) fn queue_stream_terminal_frame(
        session: &mut DeviceSession,
        stream_id: u64,
        terminal: Terminal,
    ) -> bool {
        Self::queue_stream_terminal_frame_mode(session, stream_id, terminal, false)
    }

    /// Queue one relay->connector terminal frame.  An HTTP stream may follow
    /// its own FIN with a RESET (docs/protocol.md: RESET "may follow FIN
    /// solely to reset the stream"), so an unfinished response can still be
    /// aborted after the request half-closed; an echo stream keeps its first
    /// terminal.
    pub(super) fn queue_stream_terminal_frame_mode(
        session: &mut DeviceSession,
        stream_id: u64,
        terminal: Terminal,
        reset_after_fin: bool,
    ) -> bool {
        let Some(data_tx) = session.data_tx().cloned() else {
            return false;
        };
        let queue_budget = session.queue_budget.clone();
        let generation = session.generation;
        let epoch = session.key.epoch;
        let Some(stream) = session.streams.get_mut(&stream_id) else {
            return true;
        };
        let send_direction = stream.sequence.direction(Direction::RelayToConnector);
        match send_direction.send_terminal() {
            None => {}
            Some(Terminal::Fin) if reset_after_fin && matches!(terminal, Terminal::Reset(_)) => {}
            Some(_) => return true,
        }
        let Some(sequence) = send_direction.last_emitted().checked_add(1) else {
            return false;
        };
        let ack = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous();
        let frame = match terminal {
            Terminal::Fin => Frame::fin(epoch, generation, stream_id, sequence, ack),
            Terminal::Reset(reason) => {
                Frame::reset(epoch, generation, stream_id, sequence, ack, reason)
            }
        };
        // Every RESET retains its reason through ACK, independently of
        // the encoded writer copy. FIN has no retained payload. A deferred
        // peer RESET reply is flow control just like the inline reply, even
        // when the first attempt ran out of writer slots rather than bytes.
        let receive = stream.sequence.direction(Direction::ConnectorToRelay);
        let reserved_reset = matches!(terminal, Terminal::Reset(_))
            && (receive.discarding_data()
                || matches!(receive.receive_terminal(), Some(Terminal::Reset(_))));
        let retained = frame.payload.len();
        if !queue_sequence_update(
            &data_tx,
            &queue_budget,
            &mut stream.sequence,
            frame,
            reserved_reset,
        ) {
            return false;
        }
        stream.budget_bytes += retained;
        stream.terminal_published(generation);
        Self::retire_terminal_fin_failure(session, stream_id);
        true
    }

    /// After the relay writer resumes on a writable carrier (the candidate
    /// after COMMITTED, or the old carrier after a coordinated ABORTED), emit
    /// every frame held while the writer was frozen: deferred application
    /// records first, in FIFO order, then any deferred terminal, each with the
    /// continuing sequence.  A no-op while still frozen or without an active
    /// carrier, so it is safe to call opportunistically.
    pub(super) fn flush_frozen_writes(&mut self, key: &SessionKey) {
        let ready = self
            .session_for(key)
            .is_some_and(|session| !Self::rotation_frozen(session) && session.data_tx().is_some());
        if !ready {
            return;
        }
        let stream_ids = self
            .session_for(key)
            .map(|session| {
                let mut ids: Vec<u64> = session.streams.keys().copied().collect();
                ids.sort_unstable();
                ids
            })
            .unwrap_or_default();
        for stream_id in stream_ids {
            self.retry_pending_echo_records(key, stream_id);
            self.flush_pending_terminal(key, stream_id);
        }
        // Unary echoes whose authorization completed while frozen (M7-C93).
        let deferred = self
            .session_mut(key)
            .map(|session| {
                let mut deferred: Vec<(u64, DeviceChallenge, ChallengeAuthorizationResult)> =
                    session
                        .pending
                        .iter_mut()
                        .filter_map(|(stream_id, pending)| {
                            let held = pending
                                .exchange
                                .apply(UnaryEvent::HeldResultTaken)
                                .ok()
                                .flatten()?;
                            let (challenge, result) = *held;
                            Some((*stream_id, challenge, result))
                        })
                        .collect();
                deferred.sort_unstable_by_key(|(stream_id, _, _)| *stream_id);
                deferred
            })
            .unwrap_or_default();
        for (_, challenge, result) in deferred {
            self.finish_device_challenge(key.clone(), challenge, result);
        }
        // Abandoned unary echoes whose RESET was held by the freeze (M7-C94).
        let abandoned = self
            .session_for(key)
            .map(|session| {
                let mut ids: Vec<u64> = session
                    .pending
                    .iter()
                    .filter(|(_, pending)| pending.exchange.abandoned())
                    .map(|(stream_id, _)| *stream_id)
                    .collect();
                ids.sort_unstable();
                ids
            })
            .unwrap_or_default();
        for stream_id in abandoned {
            if !self.advance_abandoned_unary(key, stream_id) {
                break;
            }
        }
    }

    /// Emit one stream's deferred terminal once every deferred application
    /// record ahead of it has been emitted and the writer is unfrozen.  The
    /// terminal keeps its place at the tail of the stream's sequence space.
    pub(super) fn flush_pending_terminal(&mut self, key: &SessionKey, stream_id: u64) {
        let terminal = self.session_for(key).and_then(|session| {
            if Self::rotation_frozen(session)
                || session.data_tx().is_none()
                || session.active_disconnect_pending()
            {
                return None;
            }
            let stream = session.streams.get(&stream_id)?;
            if !stream.pending_records.is_empty() {
                return None;
            }
            stream.pending_terminal
        });
        let Some(terminal) = terminal else {
            return;
        };
        // An HTTP stream's deferred RESET may follow its own already
        // sequenced FIN (docs/protocol.md); an echo stream keeps its first
        // terminal.
        let emitted = self.session_mut(key).is_some_and(|session| {
            let reset_after_fin = session
                .streams
                .get(&stream_id)
                .is_some_and(|stream| stream.http.is_some());
            Self::queue_stream_terminal_frame_mode(session, stream_id, terminal, reset_after_fin)
        });
        if emitted {
            if let Some(session) = self.session_mut(key)
                && let Some(stream) = session.streams.get_mut(&stream_id)
            {
                stream.pending_terminal = None;
                stream.terminal_fin_failure = false;
                Self::retire_terminal_fin_failure(session, stream_id);
            }
        } else if !self
            .session_for(key)
            .is_some_and(DeviceSession::active_disconnect_pending)
        {
            if let Some(session) = self.session_mut(key)
                && let Some(stream) = session.streams.get_mut(&stream_id)
            {
                // E1-27: a FIN held behind a rotation freeze was offered at
                // the close; now that the carrier refused it, it is an
                // unpublished FIN.  A refresh confirmed here would have the
                // connector dispatch what it holds and then wait for a FIN
                // that may never come.  The withdrawal is final even if the
                // retry later publishes the FIN.
                stream.clean_close.apply(CleanCloseEvent::EndedOtherwise);
            }
            self.mark_terminal_fin_failure(key, stream_id);
        }
    }

    /// Queue one length-prefixed application record without waiting for a
    /// socket writer.  The shared queue budget charges every encoded frame;
    /// a dropped/retired candidate therefore cannot create a second budget.
    pub(super) fn write_echo_stream(
        &mut self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        body: Vec<u8>,
        response: impl Into<StreamWriteReply>,
    ) {
        self.write_echo_stream_inner(key, stream_id, operation_id, body, response.into(), false);
    }

    pub(super) fn write_echo_stream_inner(
        &mut self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        body: Vec<u8>,
        response: StreamWriteReply,
        from_pending_credit: bool,
    ) {
        if body.len() > wire::MAX_BODY_BYTES {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            }));
            return;
        }
        let now = Utc::now();
        let [standard_records, large_records] =
            [false, true].map(|large| self.options.limits.records_per_stream(large));
        let configured_queue_bytes = self.options.limits.max_queue_bytes;
        let Some(session) = self.session_mut(&key) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            }));
            return;
        };
        let max_pending_operations = if session.http_openings.large_profile() {
            large_records
        } else {
            standard_records
        };
        let max_queue_bytes = configured_queue_bytes.min(session.queue_budget.limit());
        let can_recover = session.supports_data_recovery();
        let carrier = session.active_carrier.as_ref();
        let data_tx = carrier.map(|active| &active.tx);
        let recovering = session
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Recovering);
        let writer_frozen = Self::rotation_frozen(session);
        if data_tx.is_none() && !recovering {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            }));
            return;
        }
        let queue_budget = session.queue_budget.clone();
        let generation = session.generation;
        let Some(stream) = session.streams.get_mut(&stream_id) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "STREAM_NOT_FOUND",
                execution: "not_dispatched",
            }));
            return;
        };
        // A record parked before the owner's FIN (for credit, replay room or
        // a full writer) was written before it, so it is still sequenced
        // ahead of that FIN (M6-C190); only a new write after the FIN, or
        // anything after a local RESET, is refused.
        let locally_ended = stream.http.as_ref().is_some_and(|http| {
            if from_pending_credit {
                http.local_reset_sent()
            } else {
                http.local_terminal()
            }
        });
        // A released stream (its `closed` fired: a refused OPEN, M6-C210, or
        // a consumer close of a pending OPEN) takes no new record, as its
        // read side delivers nothing more.
        if stream.operation_id != operation_id
            || stream.terminal
            || locally_ended
            || stream.closed.is_cancelled()
        {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "STREAM_NOT_FOUND",
                execution: "not_dispatched",
            }));
            return;
        }
        // An HTTP stream carries raw record bytes: no length prefix, and a
        // write completes when its chunk is sequenced.
        let raw = stream.http.is_some();
        if !raw && matches!(response, StreamWriteReply::Http(_)) {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "STREAM_NOT_FOUND",
                execution: "not_dispatched",
            }));
            return;
        }
        if stream.grant.valid_until <= now || stream.consumer_expires_at <= now {
            stream.authorization_failure_code = Some("AUTHORIZATION_EXPIRED");
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "AUTHORIZATION_EXPIRED",
                execution: "not_dispatched",
            }));
            return;
        }
        if !from_pending_credit
            && raw
            && stream.pending_records.is_empty()
            && data_tx.is_none_or(|tx| !tx.is_closed())
            && http_stream::waits(&queue_budget, body.len())
            && let StreamWriteReply::Http(reply) = response
        {
            let _ = reply.send(HttpWrite::wait(
                key,
                operation_id,
                body,
                queue_budget,
                stream.closed.clone(),
            ));
            return;
        }
        if writer_frozen {
            // docs/protocol.md "Freeze each writer": from QUIESCE until the
            // candidate is activated by COMMITTED (or the old carrier resumes
            // after a coordinated ABORTED), and throughout recovery, the
            // relay->connector writer emits no sequenced frame.  Hold the
            // record in the existing bounded FIFO, charged to the session queue
            // budget, and flush it on the writable carrier afterwards with the
            // continuing sequence.  The record is never emitted on the frozen
            // carrier and never silently dropped; the bound produces the same
            // typed capacity refusal used elsewhere.
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        }
        if stream
            .authorized_until
            .is_none_or(|deadline| deadline <= Instant::now())
            || !stream.early_http_room(body.len())
        {
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        }
        let Some(data_tx) = data_tx else {
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        };
        // A record already held for credit or a recovering carrier owns the
        // next logical response slot.  Queue subsequent writes behind it so
        // the public consumer cannot overtake the blocked prefix.
        if !from_pending_credit && !stream.pending_records.is_empty() {
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        }
        let prefix_len = if raw { 0 } else { 4 };
        let Some(record_len) = body.len().checked_add(prefix_len) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            }));
            return;
        };
        let Ok(record_len_u32) = u32::try_from(body.len()) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            }));
            return;
        };
        // A logical record may span multiple tunnel DATA frames.  Admit the
        // complete record against the cumulative send credit before emitting
        // its first chunk; otherwise a maximum record can partially emit and
        // turn a transient lack of WINDOW_UPDATE into a terminal consumer
        // failure.  Keep the whole record in the bounded FIFO until the
        // connector advertises enough absolute credit.
        let record_len_u64 = u64::try_from(record_len).unwrap_or(u64::MAX);
        let send_direction = stream.sequence.direction(Direction::RelayToConnector);
        let record_fits_credit = send_direction
            .sent_bytes()
            .checked_add(record_len_u64)
            .is_some_and(|attempted| attempted <= send_direction.send_credit())
            && (!raw || Self::http_chunk_fits_replay(send_direction, record_len));
        if !record_fits_credit {
            // Attribution only: the record is parked exactly as before, and
            // this marker records *why* it is parked so a terminal reached
            // while it is still parked can name delayed credit instead of a
            // generic close.  It changes no admission or queue decision.
            stream.credit_held = true;
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                let parked = stream.pending_record_bytes;
                if let Some(http) = stream.http.as_mut() {
                    http.note_parked(parked);
                }
                stream.pending_records.push_back((body, response));
            }
            return;
        }

        if raw {
            let starts_early = stream.reserved_http()
                && stream.admission.open_pending()
                && stream.send_bytes == 0
                && !body.is_empty();
            let body = match http_stream::enqueue_http_chunk(
                stream,
                key.epoch,
                generation,
                data_tx,
                &queue_budget,
                body,
            ) {
                Ok(()) => {
                    if starts_early {
                        let count = &mut self.http_maintenance.openings[2];
                        *count = count.saturating_add(1);
                    }
                    let _ = response.send(Ok(Vec::new()));
                    self.http_maintenance.clear_writer_held(&key, stream_id);
                    self.record_application_dispatch();
                    self.note_freeze_data(&key, DataWay::Request, generation, stream_id);
                    return;
                }
                Err(http_stream::HttpQueueError::WriterFull(body)) => body,
                // The physical registration publishes its loss before closing
                // the receiver. Check after try_reserve so a concurrent close
                // cannot turn an unsequenced POST chunk into a failed write.
                Err(http_stream::HttpQueueError::WriterClosed(body))
                    if can_recover && carrier.is_some_and(DataCarrier::closing_for_disconnect) =>
                {
                    body
                }
                Err(http_stream::HttpQueueError::WriterClosed(_)) => {
                    let _ = response.send(Err(EchoOutcome::Failure {
                        code: REVERSE_CHANNEL_UNAVAILABLE_REASON,
                        execution: "not_dispatched",
                    }));
                    return;
                }
                Err(http_stream::HttpQueueError::Refused(code)) => {
                    let _ = response.send(Err(EchoOutcome::Failure {
                        code,
                        execution: "not_dispatched",
                    }));
                    return;
                }
            };
            // M6-C190: before this, a chunk refused by a momentarily full
            // writer queue failed the write, the ingress's outbound pump
            // ended without telling the device, and the device waited out
            // its 10 s first-HEAD or record budget, or its 30 s operation
            // deadline, before the consumer learned anything (measured on
            // hosted load: 6 -- 59 `HTTP_DEADLINE_EXCEEDED` per 30 s MCP
            // step from 32 workers).  The chunk now parks at the head of the
            // stream's bounded FIFO, charged to the same budgets as a
            // credit-held record, and is retried in order after every
            // command and on the tick until the writer takes it.  Nothing is
            // sequenced, so there is no gap and nothing to replay.
            if stream.pending_records.len() < max_pending_operations
                && stream.pending_record_bytes.saturating_add(body.len()) <= max_queue_bytes
                && reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                let parked = stream.pending_record_bytes;
                let first_park = stream.http.as_mut().is_some_and(|http| {
                    http.note_parked(parked);
                    let first = !http.trace.head_writer_parked;
                    http.trace.head_writer_parked = true;
                    if first {
                        http.trace.writer_parks = http.trace.writer_parks.saturating_add(1);
                    }
                    first
                });
                // Either this record came off the head of the FIFO for a
                // retry, or the FIFO was empty (a later write queues behind
                // a non-empty one above): the head is its place either way.
                stream.pending_records.push_front((body, response));
                self.http_maintenance.note_writer_held(&key, stream_id);
                if first_park {
                    self.http_maintenance.writer_parks_total =
                        self.http_maintenance.writer_parks_total.saturating_add(1);
                } else {
                    self.http_maintenance.writer_reparks_total =
                        self.http_maintenance.writer_reparks_total.saturating_add(1);
                }
                return;
            }
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_UNAVAILABLE",
                execution: "not_dispatched",
            }));
            return;
        }

        let StreamWriteReply::Echo(response) = response else {
            return;
        };
        // MPATH-06: a live writer that is only full for a moment is back
        // pressure for an echo record too, as it is for a raw chunk above
        // (M6-C190).  Refusing it closed the consumer's stream when many
        // records were due at once, as after a handover on a busy machine.
        // Nothing is sequenced for a parked record.
        if echo_waits_for_writer(data_tx, record_len) {
            if stream.pending_records.len() < max_pending_operations
                && stream.pending_record_bytes.saturating_add(body.len()) <= max_queue_bytes
                && reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream
                    .pending_records
                    .push_front((body, StreamWriteReply::Echo(response)));
                self.http_maintenance.note_writer_held(&key, stream_id);
            } else {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            }
            return;
        }
        let mut record = Vec::with_capacity(record_len);
        record.extend_from_slice(&record_len_u32.to_be_bytes());
        record.extend_from_slice(&body);
        // Sequence reservation and enqueue are one transaction for the whole
        // record (docs/m7-edge-cases.md EC-030): the sequence numbers are
        // taken on a candidate copy of the stream state, the stream and
        // session budgets are reserved for every chunk, and the writer slots
        // are reserved for every chunk before any frame is handed to the
        // carrier.  A refusal at any step releases everything and leaves
        // `last_emitted` and `sent_bytes` exactly where they were, so a frame
        // the carrier never accepted can neither consume a sequence number
        // (which would leave a permanent gap the connector waits on forever)
        // nor leave a partial record on the wire.
        let mut candidate_sequence = stream.sequence.clone();
        let mut encoded_chunks =
            Vec::with_capacity(record.len().div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN));
        let mut reserved_stream_bytes = 0usize;
        let mut failure: Option<EchoOutcome> = None;
        for chunk in record.chunks(tunnel_protocol::MAX_PAYLOAD_LEN) {
            let Some(sequence) = candidate_sequence
                .direction(Direction::RelayToConnector)
                .last_emitted()
                .checked_add(1)
            else {
                failure = Some(EchoOutcome::Failure {
                    code: "STREAM_LIMIT",
                    execution: "not_dispatched",
                });
                break;
            };
            let ack = candidate_sequence
                .direction(Direction::ConnectorToRelay)
                .recv_contiguous();
            let frame = Frame::data(
                key.epoch,
                generation,
                stream_id,
                sequence,
                ack,
                chunk.to_vec(),
            );
            if !reserve_m2_bytes(&queue_budget, stream, chunk.len()) {
                failure = Some(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
                break;
            }
            reserved_stream_bytes = reserved_stream_bytes.saturating_add(chunk.len());
            if candidate_sequence
                .send_frame(Direction::RelayToConnector, &frame)
                .is_err()
            {
                failure = Some(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
                break;
            }
            match frame.encode() {
                Ok(encoded) => encoded_chunks.push(encoded),
                Err(_) => {
                    failure = Some(EchoOutcome::Failure {
                        code: "FRAME_LIMIT",
                        execution: "not_dispatched",
                    });
                    break;
                }
            }
        }
        if failure.is_none() {
            let total_queued_bytes = encoded_chunks.iter().map(Vec::len).sum::<usize>();
            if !queue_budget.reserve_data(total_queued_bytes) {
                queue_budget.pressure().record_data_refusal();
                failure = Some(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
            } else {
                match data_tx.try_reserve_many(encoded_chunks.len()) {
                    Ok(permits) => {
                        let pressure = queue_budget.pressure();
                        for (permit, encoded) in permits.zip(encoded_chunks.drain(..)) {
                            let bytes = encoded.len();
                            permit.send(DataOutbound::Binary(QueuedBytes::new(
                                encoded,
                                queue_budget.clone(),
                            )));
                            pressure.record_data_enqueue(bytes);
                        }
                        pressure.latch_data_depth(data_occupancy(data_tx).depth);
                    }
                    Err(_) => {
                        queue_budget.release(total_queued_bytes);
                        queue_budget.pressure().record_data_refusal();
                        failure = Some(EchoOutcome::Failure {
                            code: "REVERSE_CHANNEL_UNAVAILABLE",
                            execution: "not_dispatched",
                        });
                    }
                }
            }
        }
        if let Some(outcome) = failure {
            release_m2_bytes(&queue_budget, stream, reserved_stream_bytes);
            let _ = response.send(Err(outcome));
            return;
        }
        stream.sequence = candidate_sequence;
        stream.send_bytes = stream.send_bytes.saturating_add(body.len());
        stream.response_records.push_back(response);
        self.record_application_dispatch();
        self.note_freeze_data(&key, DataWay::Request, generation, stream_id);
    }

    /// Whether one raw HTTP chunk fits the stream's retained replay capacity.
    /// Unlike an echo record, an HTTP write never waits for a response, so a
    /// chunk the replay buffer cannot retain parks until ACKs release it
    /// instead of failing the stream.
    pub(super) fn http_chunk_fits_replay(
        direction: &tunnel_protocol::DirectionState,
        len: usize,
    ) -> bool {
        let limits = direction.limits();
        direction
            .replay_bytes()
            .checked_add(len)
            .is_some_and(|bytes| bytes <= limits.max_replay_bytes)
            && direction
                .replay_len()
                .checked_add(len.div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN).max(1))
                .is_some_and(|frames| frames <= limits.max_replay_frames)
    }

    /// Retry records held back by cumulative send credit in FIFO order.  The
    /// first record remains at the head until its complete length fits, so a
    /// later consumer write can never overtake a blocked maximum record.
    pub(super) fn retry_pending_echo_records(&mut self, key: &SessionKey, stream_id: u64) {
        loop {
            let Some((body_len, record_fits_credit, operation_id, needs_writer)) = self
                .session_for(key)
                .and_then(|session| {
                    // While the writer is frozen at its rotation fence, held
                    // records stay queued; flushing would emit on the old
                    // carrier past the fence.  They flush after activation.
                    if Self::rotation_frozen(session) {
                        return None;
                    }
                    Some((session, session.streams.get(&stream_id)?))
                })
                .and_then(|(session, stream)| {
                    let writer = session.data_tx()?;
                    if session.active_disconnect_pending()
                        || stream.pending_records.is_empty()
                        || stream.terminal
                        || stream.authorization_in_flight
                        || stream
                            .authorized_until
                            .is_none_or(|deadline| deadline <= Instant::now())
                    {
                        return None;
                    }
                    let (body, response) = stream.pending_records.front()?;
                    if !stream.early_http_room(body.len()) {
                        return None;
                    }
                    let raw = stream.http.is_some();
                    let record_len = body.len().checked_add(if raw { 0 } else { 4 })?;
                    let direction = stream.sequence.direction(Direction::RelayToConnector);
                    let fits_replay = !raw || Self::http_chunk_fits_replay(direction, record_len);
                    // M6-C190 review: the writer slots a raw record needs,
                    // checked before the record is popped, so a retry against
                    // a still-full writer costs one comparison instead of a
                    // copy of the stream's sequence state and an encode.
                    // A parked body is already charged. Keep it in place
                    // until its encoding would also fit. Never return a
                    // parked record to the pump or let a FIN pass it.
                    let needs_writer = if raw {
                        writer.capacity()
                            < record_len.div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN).max(1)
                            || (matches!(response, StreamWriteReply::Http(_))
                                && !writer.is_closed()
                                && http_stream::temporarily_full(
                                    &session.queue_budget,
                                    record_len,
                                    body.len(),
                                ))
                    } else {
                        echo_waits_for_writer(writer, record_len)
                    };
                    let record_len = u64::try_from(record_len).ok()?;
                    Some((
                        body.len(),
                        fits_replay
                            && direction
                                .sent_bytes()
                                .checked_add(record_len)
                                .is_some_and(|attempted| attempted <= direction.send_credit()),
                        stream.operation_id.clone(),
                        needs_writer,
                    ))
                })
            else {
                return;
            };
            if !record_fits_credit {
                return;
            }
            if needs_writer {
                // Still full: keep the record where it is and look again
                // after the next command or tick.
                self.http_maintenance.note_writer_held(key, stream_id);
                return;
            }

            let Some((body, response)) = self.session_mut(key).and_then(|session| {
                let queue_budget = session.queue_budget.clone();
                let stream = session.streams.get_mut(&stream_id)?;
                let pending = stream.pending_records.pop_front()?;
                // The head record the credit decision parked is admitted now,
                // so the delayed-credit marker no longer describes this
                // stream.  `write_echo_stream_inner` re-arms it below if the
                // next record is parked for credit again.
                stream.credit_held = false;
                stream.pending_record_bytes = stream.pending_record_bytes.saturating_sub(body_len);
                release_m2_bytes(&queue_budget, stream, body_len);
                Some(pending)
            }) else {
                return;
            };
            self.write_echo_stream_inner(
                key.clone(),
                stream_id,
                operation_id,
                body,
                response,
                true,
            );
            // The writer queue is still full and the record went back to the
            // head (M6-C190): the next retry is after a later command.
            if self.http_maintenance.is_writer_held(key, stream_id) {
                return;
            }
        }
    }

    /// Retry every stream whose head record a full writer queue parked
    /// (M6-C190, MPATH-06), data first and then any terminal waiting behind it.  A
    /// no-op when nothing is parked.  This is the explicit fleet-wide pass;
    /// ordinary command and tick paths use [`Self::retry_writer_held_http_for`]
    /// so a parked session is not rescanned once per sibling session.
    ///
    /// Cost (M6-C190 review): a session whose writer has no free slot is
    /// skipped with one comparison, and within a session each stream's head
    /// record is checked against the writer's room before it is popped, so
    /// a command that frees nothing costs O(sessions with parked streams).
    ///
    /// Bound: a parked chunk waits for the writer to drain, which is noticed
    /// after the next command or within the 500 ms tick.  New writes run
    /// before the retry and can take freed slots first, so a parked chunk has
    /// no priority over them; how long it can stay parked is bounded not by
    /// this loop but by the device's own budgets (10 s first-HEAD or record,
    /// 30 s operation deadline), after which the device resets the stream,
    /// by a consumer or relay RESET, which discards the parked records, and
    /// by the session's own writer fences (a writer that accepts nothing for
    /// the flow-control or terminal-FIN window closes the session).
    #[cfg(test)]
    pub(super) fn retry_writer_held_http(&mut self) {
        if self.http_maintenance.writer_held.is_empty() {
            return;
        }
        let keys: Vec<SessionKey> = self.http_maintenance.writer_held.keys().cloned().collect();
        for key in keys {
            self.retry_writer_held_http_for(&key);
        }
    }

    /// Retry parked HTTP records for one exact authenticated session key.
    /// Keeping this unit of work keyed is what lets the maintenance tick visit
    /// each parked session once instead of scanning the whole parked map from
    /// inside every session's tick work.  BTreeSet stream IDs retain the
    /// existing per-session FIFO/fairness rule.
    pub(super) fn retry_writer_held_http_for(&mut self, key: &SessionKey) {
        if !self.http_maintenance.is_writer_held_session(key) {
            return;
        }
        // Owed ACKs first (M6-C190 review): they are flow control, and the
        // session is fenced if the carrier takes none of them for
        // `OWNER_FORGET_FAILURE_TIMEOUT`. Parked data retried ahead of them
        // on a slowly draining writer would take every freed slot and trip
        // that fence although the writer is making progress.
        self.retry_owed_acks(key);
        let room = self.session_for(key).map(|session| {
            (
                !Self::rotation_frozen(session)
                    && !session.active_disconnect_pending()
                    && session.owed_acks.is_empty(),
                session.data_tx().map_or(0, mpsc::Sender::capacity),
            )
        });
        match room {
            // The session is gone: nothing of it can be sent.
            None => {
                self.http_maintenance.writer_held.remove(key);
                return;
            }
            // Frozen (`flush_frozen_writes` sends its records after
            // activation), still owing ACKs, or still full: skip the whole
            // session.
            Some((false, _) | (_, 0)) => return,
            Some(_) => {}
        }
        let stream_ids: Vec<u64> = self
            .http_maintenance
            .writer_held
            .get(key)
            .map(|streams| streams.iter().copied().collect())
            .unwrap_or_default();
        for stream_id in stream_ids {
            self.http_maintenance.clear_writer_held(key, stream_id);
            self.retry_pending_echo_records(key, stream_id);
            self.flush_pending_terminal(key, stream_id);
            if self.http_maintenance.is_writer_held(key, stream_id) {
                // This stream's head still does not fit, and later streams
                // wait behind it in stream order.
                break;
            }
        }
    }

    /// Resolve the current full session identity for a device scope before a
    /// scoped command retry. Session replacement and close remove parked
    /// entries, so an absent current session has nothing to retry.
    pub(super) fn retry_writer_held_http_for_scope(&mut self, scope: &DeviceScope) {
        // After every command, and most find nothing parked.
        if self.http_maintenance.writer_held.is_empty() {
            return;
        }
        let Some(key) = self.sessions.get(scope).map(|session| session.key.clone()) else {
            return;
        };
        self.retry_writer_held_http_for(&key);
    }

    #[cfg(test)]
    pub(super) fn close_echo_stream(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
    ) -> bool {
        self.close_echo_stream_with_cause(key, stream_id, operation_id, None)
    }

    pub(super) fn close_echo_stream_with_cause(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        cause: Option<StreamTerminalCause>,
    ) -> bool {
        self.close_echo_stream_from(
            key,
            stream_id,
            operation_id,
            cause,
            PeerAdmissionAtClose::LiveOrLocal,
        )
    }

    /// Close one consumer stream.  `cause` is the typed first cause the
    /// caller proved, and `peer_admission` what a forwarded stream's owner
    /// handler knew of its ingress's admission; both also decide whether the
    /// stream keeps answering a refresh (see [`CleanCloseFacts`]).
    pub(super) fn close_echo_stream_from(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        cause: Option<StreamTerminalCause>,
        peer_admission: PeerAdmissionAtClose,
    ) -> bool {
        // A consumer can disappear while its OPEN is still pending admission:
        // the public handler was dropped before the 101, the socket closed
        // before OPENED, or the unclaimed lease expired. A reserved HTTP
        // opening may already have bounded, sequenced bytes on the other
        // carrier. They cannot prove admission. Ordinary openings have no
        // early frames. Keep the exact OPEN identity, stop the unclaimed-lease
        // path, and defer the real terminal transition until the owner proves
        // OPENED (a real FIN) or REJECTED (a no-stream FORGET).  The actor
        // tick fails the fenced session closed if neither arrives by the
        // admission deadline.  Repeated closes are idempotent here.
        //
        // EC-061: the diagnostic clock is cloned out before any session
        // borrow so both release sites below can stamp inside their borrow.
        // Stamping is attribution only; it takes no session lock.
        let fault_clock = self.peer_fault_diagnostics.clone();
        let tenant_id = key.tenant_id;
        let mut pending_unregister: Option<OwnerUnregisterEvent> = None;
        let mut released_pending_open = false;
        if let Some(session) = self.session_mut(key) {
            let queue_budget = session.queue_budget.clone();
            if let Some(stream) = session.streams.get_mut(&stream_id)
                && stream.operation_id == operation_id
                && stream.admission.open_pending()
                && !stream.terminal
            {
                // Idempotent for a repeated close; the first cause is kept.
                stream
                    .admission
                    .apply(AdmissionEvent::RegistrationDropped { cause });
                stream.admission_lease.cancel();
                // EC-061 ordering: every guard that decides this release has
                // already passed, and the release is the next statement.  A
                // closure tuple with a lower sequence is therefore provably
                // recorded before this registration was dropped.  Stamping
                // after the release would be unsound: a tuple recorded in the
                // window between them would still compare as ordered.
                pending_unregister = Some(Self::owner_unregister_event(
                    &fault_clock,
                    tenant_id,
                    key,
                    OwnerUnregisterKind::ConsumerStream,
                ));
                Self::release_echo_stream_state(stream, &queue_budget, false);
                released_pending_open = true;
            }
        }
        if let Some(event) = pending_unregister.take() {
            self.retain_owner_unregister_event(event);
        }
        if released_pending_open {
            return true;
        }
        // Set only by the terminal-frame refusal below, from state sampled at
        // the refusal itself.
        let mut queue_exhausted = false;
        // Set with it: the refusal found no live carrier at all.
        let mut carrier_lost = false;
        let mut close_terminal = Terminal::Fin;
        let disposition = {
            let Some(session) = self.session_mut(key) else {
                return true;
            };
            // The relay->connector writer is frozen at its immutable rotation
            // fence from QUIESCE until the candidate is activated (or the old
            // carrier resumes after a coordinated ABORTED); recovery freezes it
            // the same way. An announced physical loss is the same deferred
            // writer state until DisconnectData enters recovery: the closed
            // sender is not a publication refusal, and its terminal must stay
            // ordered for the successor carrier.
            // docs/protocol.md "Freeze each writer".
            let writer_deferred =
                Self::rotation_frozen(session) || session.active_disconnect_pending();
            let reset_sequenced = {
                let Some(stream) = session.streams.get_mut(&stream_id) else {
                    return true;
                };
                if stream.operation_id != operation_id {
                    return true;
                }
                if stream.terminal {
                    // A connector RESET already ended an HTTP stream; its
                    // bounded high-water record is still taken once here
                    // (or at reclamation while a terminal is deferred).
                    if stream.pending_terminal.is_none()
                        && let Some(record) = Self::http_owner_record(stream)
                    {
                        self.http_owner_records.stream(record);
                    }
                    return true;
                }
                // The public ingress also enforces the verified token deadline
                // and can close its peer stream before an in-flight
                // authorization refresh returns. Preserve the owner-held expiry
                // at this first terminal transition instead of losing it as a
                // generic close. An earlier explicit failure or terminal result
                // remains final.
                if stream.consumer_expires_at <= Utc::now()
                    && stream.authorization_failure_code.is_none()
                {
                    stream.authorization_failure_code = Some("AUTHORIZATION_EXPIRED");
                }
                // A handler can drop after requesting a RESET, even after
                // the writer froze. Keep the first reason and never turn
                // an adapter failure into an out-of-band CANCEL.
                let sent_reset = stream
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .send_terminal()
                    .filter(|terminal| matches!(terminal, Terminal::Reset(_)));
                if let Some(reset @ Terminal::Reset(_)) = sent_reset.or(stream.pending_terminal) {
                    close_terminal = reset;
                } else {
                    // An HTTP stream closes with FIN only when both directions
                    // already finished; anything else is a cancellation, so
                    // truncation can never look like a completed exchange.
                    if stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .discarding_data()
                    {
                        let reason = tunnel_protocol::reset_reason::ADAPTER_FAILURE;
                        close_terminal = Terminal::Reset(reason);
                        if let Some(http) = stream.http.as_mut() {
                            http.mark_local_reset(reason);
                        }
                    } else if let Some(http) = stream.http.as_mut()
                        && !http.completed()
                    {
                        close_terminal = Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED);
                        http.mark_local_reset(tunnel_protocol::reset_reason::CANCELLED);
                    }
                    if cause == Some(StreamTerminalCause::PermissionRanOut) {
                        let reason = tunnel_protocol::reset_reason::AUTHORIZATION_STALE;
                        close_terminal = Terminal::Reset(reason);
                    }
                }
                sent_reset.is_some()
            };
            if reset_sequenced
                || !writer_deferred
                    && Self::queue_stream_terminal_frame_mode(
                        session,
                        stream_id,
                        close_terminal,
                        matches!(close_terminal, Terminal::Reset(_)),
                    )
            {
                TerminalDisposition::Emitted
            } else if writer_deferred || session.active_disconnect_pending() {
                // Closure can race the queue attempt. Keep the terminal
                // behind earlier DATA until the successor is active.
                let stream = session
                    .streams
                    .get_mut(&stream_id)
                    .expect("stream checked above");
                if matches!(close_terminal, Terminal::Reset(_)) {
                    stream.pending_terminal = Some(close_terminal);
                    if let Some(http) = stream.http.as_mut() {
                        http.note_reset_deferred();
                    }
                } else {
                    stream.pending_terminal.get_or_insert(Terminal::Fin);
                }
                TerminalDisposition::Deferred
            } else {
                // Sampled at the refusal itself, not reconstructed later: a
                // *live* carrier whose bounded writer slots or data-lane byte
                // budget have no headroom is queue exhaustion.  A missing,
                // closed or unencodable carrier is carrier loss, which this
                // site deliberately leaves unclassified.
                let carrier_live = session
                    .data_tx()
                    .is_some_and(|data_tx| !data_tx.is_closed());
                let slots_full = session
                    .data_tx()
                    .is_some_and(|data_tx| data_tx.capacity() == 0);
                let budget_full = session.queue_budget.data_exhausted();
                queue_exhausted = carrier_live && (slots_full || budget_full);
                carrier_lost = !carrier_live;
                TerminalDisposition::Failed
            }
        };
        let fin_queued = !matches!(disposition, TerminalDisposition::Failed);
        if matches!(disposition, TerminalDisposition::Failed) {
            tracing::debug!(
                stream_id,
                operation_id = %operation_id,
                phase = "echo_terminal_without_fin",
                "echo close retained a terminal tombstone because the FIN was not queued"
            );
            // A terminal tombstone without an authenticated FIN cannot ever
            // satisfy owner_stream_forget_state. Start the same absolute
            // fail-closed window used by a blocked STREAM_FORGET so a closed
            // writer cannot retain the session indefinitely. The transactional
            // sequence above remains unchanged; no phantom FIN is published.
            // A *deferred* terminal is not a failure and arms no deadline.
            self.mark_terminal_fin_failure(key, stream_id);
            // An HTTP stream keeps its refused terminal for an ordered retry
            // while that deadline runs.  So does any stream whose terminal
            // was refused because the carrier is gone (E1-33): the close can
            // arrive after the carrier died and before the actor has frozen
            // the writer for the recovery that follows.  Retained, the
            // terminal is published on the successor carrier with the
            // continuing sequence, exactly as one deferred behind the freeze
            // is; dropped, nothing could ever publish it and the deadline was
            // certain to end a session that was about to recover.
            if let Some(stream) = self
                .session_mut(key)
                .and_then(|session| session.streams.get_mut(&stream_id))
                && (stream.http.is_some()
                    || stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .discarding_data()
                    || !queue_exhausted && carrier_lost)
            {
                stream.pending_terminal = Some(close_terminal);
            }
        }
        // A cancellation that is not on the wire yet (deferred behind a
        // freeze or refused by the writer queue) also reaches the device out
        // of band, so the handler stops before the RESET's sequence slot.
        if !matches!(disposition, TerminalDisposition::Emitted)
            && let Terminal::Reset(reason) = close_terminal
        {
            self.cancel_http_if_needed(key, stream_id, reason);
        }
        // Keep the exact stream sequence as a bounded terminal tombstone so
        // a valid late ACK/FIN cannot become UNKNOWN_STREAM and tear down an
        // unrelated sibling.  Terminal entries do not count against the
        // active admission ceiling, but the total retained table is capped at
        // RETAINED_ECHO_STREAM_FACTOR * max_streams_per_device.  Once that
        // bound is reached, admission returns STREAM_LIMIT until the
        // connector's StreamForget proof removes a tombstone; no identity is
        // silently evicted while late frames remain possible.
        let mut transitioned = false;
        // Sampled inside the same borrow that flips the terminal flag, before
        // `release_echo_stream_state` drains the parked records, so the
        // close-site facts are read from live state and not reconstructed.
        let mut credit_held = false;
        let mut owner_record = None;
        if let Some(session) = self.session_mut(key) {
            let queue_budget = session.queue_budget.clone();
            if let Some(stream) = session.streams.get_mut(&stream_id)
                && stream.operation_id == operation_id
            {
                transitioned = !stream.terminal;
                if transitioned {
                    // EC-061 ordering: the first terminal transition is the
                    // one that actually releases this stream's owner-side
                    // registration.  Stamp here, after the guard that decides
                    // it and before any of the release runs; a repeat close
                    // releases nothing new and must not tombstone again.
                    pending_unregister = Some(Self::owner_unregister_event(
                        &fault_clock,
                        tenant_id,
                        key,
                        OwnerUnregisterKind::ConsumerStream,
                    ));
                }
                stream.end(&mut session.ended);
                credit_held = stream.credit_held && !stream.pending_records.is_empty();
                // E1-27: only a record stream ended by the relay's own FIN --
                // on the wire, or held behind a rotation freeze -- whose
                // authorization was confirmed at least once and has no
                // failure recorded keeps answering a refresh on its merits,
                // and only when the close is a consumer's: not one caused by
                // lost peer trust, a drain or another relay-side cause.  A
                // RESET, an unpublished FIN, an expired token (recorded just
                // above as `AUTHORIZATION_EXPIRED`), a stream that was never
                // confirmed (the relay dispatched nothing on it, so the
                // connector holds no record) and every HTTP stream end the
                // offer here.  The cause is the same one the terminal event
                // below records.
                let close_site_cause = if queue_exhausted {
                    Some(StreamTerminalCause::QueueExhausted)
                } else if credit_held {
                    Some(StreamTerminalCause::DelayedCredit)
                } else {
                    None
                };
                let terminal_cause = cause.or(close_site_cause);
                if transitioned && let Some(terminal_cause) = terminal_cause {
                    // Publish before `release_echo_stream_state` cancels the
                    // adapter.  The open-refusal and admitted-terminal
                    // latches are independent, so a valid DATA overload can
                    // never be relabelled as a pre-admission refusal.
                    let _ = stream.open_refusal.set_terminal(terminal_cause);
                }
                stream.clean_close.apply(
                    CleanCloseFacts {
                        relay_fin_published: fin_queued && matches!(close_terminal, Terminal::Fin),
                        record_stream: stream.http.is_none(),
                        confirmed_once: stream.authorized_until.is_some(),
                        authorization_failed: stream.authorization_failure_code.is_some(),
                        cause: terminal_cause,
                        peer_admission,
                    }
                    .event(),
                );
                Self::release_echo_stream_state(stream, &queue_budget, false);
                // A terminal still deferred behind a rotation freeze is
                // recorded when it is reclaimed, so the record carries the
                // sequence and carrier the terminal actually used.
                if stream.pending_terminal.is_none() {
                    owner_record = Self::http_owner_record(stream);
                }
            }
        }
        if let Some(record) = owner_record {
            self.http_owner_records.stream(record);
        }
        if let Some(event) = pending_unregister {
            self.retain_owner_unregister_event(event);
        }
        // A caller that proved a cause at its own close site always wins: the
        // membership/route transition, the physical write deadline and the
        // planned drain are established where they happen and are passed in.
        // Only when no such proof exists does this site classify from the two
        // facts it owns itself, in proximity order.  Anything else stays
        // deliberately unclassified rather than guessing.
        let close_site_cause = if queue_exhausted {
            Some(StreamTerminalCause::QueueExhausted)
        } else if credit_held {
            Some(StreamTerminalCause::DelayedCredit)
        } else {
            None
        };
        let terminal_cause = cause.or(close_site_cause);
        if transitioned
            && let Some(event) = self.stream_terminal_event(
                key,
                stream_id,
                operation_id,
                "STREAM_CLOSED",
                terminal_cause,
            )
        {
            self.retain_stream_terminal_event(event);
        }
        true
    }

    /// Complete the relay-to-connector half of a connector terminal event.
    /// A peer FIN/RESET is a half-close until the relay publishes its own
    /// terminal frame; queue and sequence publication stay transactional so a
    /// full writer cannot create a phantom terminal cursor.
    pub(super) fn queue_peer_terminal_reply(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        terminal: Terminal,
    ) -> bool {
        let queued = {
            let Some(session) = self.session_mut(key) else {
                return true;
            };
            // While the relay writer is frozen at its rotation fence, or its
            // active carrier has announced physical loss, the reply to a peer
            // FIN/RESET is held (behind any deferred records) and emitted
            // after activation with the continuing sequence. Do not classify
            // the announced closed sender as a publication refusal before
            // DisconnectData enters recovery. docs/protocol.md "Freeze each
            // writer".
            let frozen = Self::rotation_frozen(session);
            if !frozen && Self::queue_stream_terminal_frame(session, stream_id, terminal) {
                return true;
            }
            if let Some(stream) = session.streams.get_mut(&stream_id) {
                // A peer RESET discards the parked upload. A request FIN
                // still waiting behind it cannot complete that upload or
                // draw on the reserved capacity for a RESET reply. Keep
                // any RESET reason already owed and never rewrite the wire.
                if stream.http.is_some()
                    && stream.pending_terminal == Some(Terminal::Fin)
                    && matches!(terminal, Terminal::Reset(_))
                {
                    stream.pending_terminal = Some(terminal);
                } else {
                    stream.pending_terminal.get_or_insert(terminal);
                }
            }
            frozen || session.active_disconnect_pending()
        };
        if !queued {
            self.mark_terminal_fin_failure(key, stream_id);
        }
        queued
    }
}
