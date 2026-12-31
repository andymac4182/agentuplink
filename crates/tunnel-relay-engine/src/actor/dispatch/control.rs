use super::super::*;

impl RelayActor {
    /// M6-C40: whether a device registration is refused because a newer
    /// process of this node holds the node's boot fence.
    pub(in crate::actor) fn refuse_registration_when_node_fenced(&self) -> bool {
        let fenced = self.node_fence.is_fenced();
        if fenced {
            tracing::debug!(
                phase = "node_fenced_refusal",
                "device registration refused: this relay process is fenced"
            );
        }
        fenced
    }

    pub(in crate::actor) fn active_sessions_for_user(&self, identity: &DeviceIdentity) -> usize {
        self.active_sessions_by_user
            .get(&UserSessionScope::from_identity(identity))
            .copied()
            .unwrap_or(0)
    }

    pub(in crate::actor) fn remove_active_session_for_user(&mut self, identity: &DeviceIdentity) {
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

    pub(in crate::actor) fn insert_session(
        &mut self,
        scope: DeviceScope,
        session: Box<DeviceSession>,
    ) {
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

    pub(in crate::actor) fn remove_session(
        &mut self,
        scope: &DeviceScope,
    ) -> Option<Box<DeviceSession>> {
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
    pub(in crate::actor) async fn close_sessions_when_node_fenced(&mut self) {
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

    pub(in crate::actor) fn begin_register_control(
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
        let skip_initial_ticket =
            idle_park::hello_selects_idle_park_lazy(&hello, options.idle_data_park_seconds);
        let issue_in_catalog =
            options.cluster.is_some() && !self.local_tickets && !skip_initial_ticket;
        let cancel = self.options.shutdown.clone();
        let node_fence = Arc::clone(&self.node_fence);
        let drain = Arc::clone(&self.drain);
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
                if cancel.is_cancelled() || drain.requested() {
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

    pub(in crate::actor) fn begin_register_forwarded_control(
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
        let skip_initial_ticket =
            idle_park::hello_selects_idle_park_lazy(&hello, options.idle_data_park_seconds);
        let issue_in_catalog =
            options.cluster.is_some() && !self.local_tickets && !skip_initial_ticket;
        let cancel = self.options.shutdown.clone();
        let node_fence = Arc::clone(&self.node_fence);
        let drain = Arc::clone(&self.drain);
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
                if cancel.is_cancelled() || drain.requested() {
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
    pub(in crate::actor) fn pending_registration(&self, device_id: Uuid) -> bool {
        let first = PendingRegistrationKey {
            device_id,
            spki: String::new(),
        };
        let mut from = self.pending_registering.range(first..);
        from.next().is_some_and(|key| key.device_id == device_id)
    }

    pub(in crate::actor) async fn enqueue_cleanup(&mut self, owner: OwnerToken) {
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

    pub(in crate::actor) async fn finish_register_control(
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
        let key = SessionKey::new(SessionIdentity {
            tenant_id: device_identity.tenant_id,
            device_id,
            session_id: claim.token.session_id.clone(),
            epoch: claim.token.epoch,
        });
        let session_id = &key.session_id;
        let welcome_message_id = wire::random_token();
        let cluster_profile = self.options.cluster.is_some();
        let catalog_required = cluster_profile && !self.local_tickets;
        if catalog_required
            && catalog_ticket.is_none()
            && !idle_park::hello_selects_idle_park_lazy(&hello, self.options.idle_data_park_seconds)
        {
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
        let idle_data_park =
            idle_park::hello_selects_idle_park(&hello, self.options.idle_data_park_seconds);
        let idle_data_park_lazy =
            idle_park::hello_selects_idle_park_lazy(&hello, self.options.idle_data_park_seconds);
        let profile = if hello
            .features
            .iter()
            .any(|feature| feature == wire::ORDERED_ROTATION_FEATURE)
        {
            RuntimeProfile::M2
        } else {
            RuntimeProfile::M1
        };
        let idle_data_park_lazy = idle_data_park_lazy && matches!(profile, RuntimeProfile::M2);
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
        if !idle_data_park_lazy {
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
        }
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
                session_id,
                claim.token.epoch,
                1,
                &data_connection_id,
                &ticket,
                cluster_profile,
            ),
            RuntimeProfile::M2 => wire::welcome_m2(wire::WelcomeM2Params {
                message_id: &welcome_message_id,
                reply_to: &hello.message_id,
                session_id,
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
                idle_data_park_lazy,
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
                session_id,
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
        let mut parked_rotation = None;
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
                Ok(state) => {
                    if idle_data_park_lazy {
                        parked_rotation = Some(idle_park::ParkedRotation {
                            config: state.config(),
                            generation: 1,
                            connection_id: data_connection_id.clone(),
                            generation_high_watermark: state.generation_high_watermark(),
                            used_connection_ids: state.used_connection_ids().clone(),
                            max_roster_entries,
                        });
                        None
                    } else {
                        Some(Box::new(RotationRuntime {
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
                        }))
                    }
                }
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
        let last_rotation = if let Some(rotation) = rotation.as_ref() {
            self.initial_last_rotation(&key, rotation.state.config().rotation_interval_ms)
        } else if let Some(parked) = parked_rotation.as_ref() {
            self.initial_last_rotation(&key, parked.config.rotation_interval_ms)
        } else {
            Instant::now()
        };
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
                told_ready: idle_data_park_lazy,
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
                idle_park: if idle_data_park_lazy {
                    idle_park::SessionPark::selected_lazy()
                } else {
                    idle_park::SessionPark::selected(
                        idle_data_park && matches!(profile, RuntimeProfile::M2),
                    )
                },
                parked_rotation,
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
}
