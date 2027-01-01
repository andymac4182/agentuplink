use super::*;
use crate::consumer_framing::ConsumerRecord;

/// A cloneable, bounded command handle used by HTTP and WebSocket tasks.
#[derive(Clone)]
pub struct RelayHandle {
    pub(super) tx: mpsc::Sender<Command>,
    pub(super) actor_load: Arc<ActorLoad>,
    pub(crate) drain: Arc<DrainState>,
    pub(super) cancel: CancellationToken,
    pub(super) terminal_cleanup: TerminalCleanupDispatcher,
    pub(super) consumer_chunk_reads: Arc<AtomicU64>,
    pub(super) consumer_write_diagnostics: ConsumerWriteDiagnostics,
    pub(super) peer_transport_diagnostics: PeerTransportDiagnostics,
    pub(super) peer_consumer_diagnostics: PeerConsumerDiagnostics,
    pub(super) peer_fault_diagnostics: PeerFaultDiagnostics,
    pub(super) http_forward_diagnostics: HttpForwardDiagnostics,
    pub(super) http_hop_aggregates: crate::http::forward::HopAggregates,
    /// Where the consumer routes count the calls of each exit, so that the
    /// calls which other relays forward are counted with them.
    pub(super) exit_counts: Arc<std::sync::OnceLock<Arc<crate::http::ScopedAdmission>>>,
    pub(super) actor_completion: ActorCompletion,
    pub(super) maintenance_completion: ActorCompletion,
    /// See [`RelayActor::fault`].
    pub(super) fault: CancellationToken,
    pub(super) background_failure: Arc<AtomicBool>,
    /// Set by `close_all` when every owner release it had to run ran inside
    /// the shutdown deadline (task row E1-33).
    pub(super) owner_release_complete: Arc<AtomicBool>,
    /// The device data route's readiness reader, shared with the actor
    /// (task row E1-34).  A watch and not a command, so installing it
    /// cannot be refused by a full command queue.
    pub(super) candidate_attach_readiness: watch::Sender<Option<CandidateAttachReadiness>>,
    /// This process's view of its node's boot fence (task row M6-C40),
    /// shared with the actor.
    pub(super) node_fence: Arc<crate::node_fence::NodeFence>,
    /// `None` only on a test handle with no task behind it.
    pub(super) actor_task: Option<SupervisedTask>,
    pub(super) maintenance_task: Option<SupervisedTask>,
    /// How many owner-claim guards the actor has parked.
    #[cfg(test)]
    pub(super) parked_claims: Arc<AtomicUsize>,
    #[cfg(test)]
    pub(super) owner_backlog: OwnerBacklog,
}

/// What a [`RelayHandle::refusing_http_writes_for_test`] script observed.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScriptedHttpOp {
    /// An HTTP stream write, refused.
    Write,
    /// An HTTP stream RESET with this reason, accepted.
    Reset(u16),
}

#[cfg(test)]
impl RelayHandle {
    /// Send to this actor, which the test runs by hand, from now on.
    pub(super) fn speak_to_for_test(&mut self, actor: &mut RelayActor) {
        let (tx, rx) = mpsc::channel(TERMINAL_CLEANUP_BATCH);
        self.terminal_cleanup = TerminalCleanupDispatcher::new(tx);
        actor.terminal_cleanup_rx = rx;
        self.tx = actor.command_tx.clone();
        self.cancel = CancellationToken::new();
        self.actor_completion = ActorCompletion::default();
    }

    /// M6-C190: a handle whose commands a script answers instead of an
    /// actor.  Every HTTP stream write is refused with `code` (as a full
    /// writer queue refuses it) and every HTTP RESET is accepted; both are
    /// reported, in order, on the returned receiver.  Other commands are
    /// dropped unanswered.
    pub(crate) fn refusing_http_writes_for_test(
        code: &'static str,
    ) -> (Self, mpsc::UnboundedReceiver<ScriptedHttpOp>) {
        let jwk = tunnel_catalog::ApprovedJwk::from_ed25519_der("scripted", &[0_u8; 32])
            .expect("test OIDC key");
        let config = tunnel_catalog::OidcConfig::new(
            "https://issuer.example",
            ["audience".to_owned()],
            vec![jwk],
        )
        .expect("test OIDC config");
        let options = RelayOptions::new(Arc::new(
            tunnel_catalog::OidcVerifier::new(config).expect("verifier"),
        ));
        let base = Self::spawn(options, Arc::new(tunnel_catalog::MemoryCatalog::new()));
        let (tx, mut rx) = mpsc::channel(8);
        let (ops_tx, ops_rx) = mpsc::unbounded_channel();
        let mut handle = base;
        handle.tx = tx;
        handle.actor_completion = ActorCompletion::default();
        tokio::spawn(async move {
            while let Some(command) = rx.recv().await {
                match command {
                    Command::WriteEchoStream { response, .. } => {
                        let _ = ops_tx.send(ScriptedHttpOp::Write);
                        let _ = response.send(Err(EchoOutcome::Failure {
                            code,
                            execution: "not_dispatched",
                        }));
                    }
                    Command::ResetHttpStream {
                        reason, response, ..
                    } => {
                        let _ = ops_tx.send(ScriptedHttpOp::Reset(reason));
                        let _ = response.send(true);
                    }
                    _ => {}
                }
            }
        });
        (handle, ops_rx)
    }

    /// Park `guard` in the live actor's handoff registry, as the actor does
    /// for a registration it starts, and return the handoff naming it.
    pub(super) async fn deposit_claim_for_test(&self, guard: OwnerClaimCleanup) -> ClaimHandoff {
        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(Command::TestMutate(Box::new(move |actor| {
                let _ = done_tx.send(actor.cleanup_state.claims.deposit(Some(guard)));
            })))
            .await
            .expect("actor accepts the test mutation");
        done_rx.await.expect("the guard was parked")
    }

    /// How many owner-claim guards are parked, wherever the registry is now.
    pub(super) fn parked_claims_for_test(&self) -> usize {
        self.parked_claims.load(Ordering::Acquire)
    }

    /// Count `bytes` of data each way on the device's session, as if
    /// they had been carried.
    pub(crate) async fn count_data_bytes_for_test(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        bytes: usize,
    ) {
        let key = DeviceScope::new(tenant_id, device_id);
        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(Command::TestMutate(Box::new(move |actor| {
                let session = actor.sessions.get(&key).expect("session");
                let pressure = session.queue_budget.pressure();
                pressure.record_data_enqueue(bytes);
                pressure.record_data_received(bytes);
                let _ = done_tx.send(());
            })))
            .await
            .expect("actor accepts the test mutation");
        done_rx.await.expect("the bytes were counted");
    }

    /// Advance only the age used to select idle exits for rebalancing.
    #[cfg(feature = "http3")]
    pub(crate) async fn age_exit_for_test(&self, key: SessionKey) {
        self.mutate_for_test(move |actor| {
            let session = actor.session_mut(&key).expect("session");
            session.joined = Instant::now()
                .checked_sub(crate::even_out::STAYED)
                .expect("a minute ago");
        })
        .await;
    }

    /// Route-test hook (task row M6-C210): put `key`'s session into a frozen
    /// scheduled rotation attempt on the live actor, and wait until it is.
    pub(crate) async fn enter_rotation_freeze_for_test(&self, key: SessionKey) {
        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(Command::TestMutate(Box::new(move |actor| {
                actor.enter_rotation_freeze_for_test(&key);
                let _ = done_tx.send(());
            })))
            .await
            .expect("actor accepts the test mutation");
        done_rx.await.expect("the freeze was entered");
    }

    /// End the freeze that [`Self::enter_rotation_freeze_for_test`] entered,
    /// as an abort that kept the old carrier does.
    pub(crate) async fn leave_rotation_freeze_for_test(&self, key: SessionKey) {
        self.mutate_for_test(move |actor| {
            let session = actor.sessions.get_mut(&key.scope()).expect("session");
            assert!(session.rotation.take().is_some(), "the session is frozen");
        })
        .await;
    }

    /// Queue one message for the session's data carrier, as the actor does,
    /// and wait for its place in the queue.
    #[cfg(feature = "http3")]
    pub(crate) async fn queue_message_for_test(&self, key: SessionKey, bytes: Vec<u8>) {
        let (writer, budget) = self
            .mutate_for_test(move |actor| {
                let session = actor.sessions.get(&key.scope()).expect("session");
                let carrier = session.active_carrier.as_ref().expect("an active carrier");
                (carrier.tx.clone(), session.queue_budget.clone())
            })
            .await;
        let place = writer.reserve().await.expect("the carrier's writer");
        while !budget.reserve_data(bytes.len()) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        place.send(DataOutbound::Binary(QueuedBytes::new(bytes, budget)));
    }

    /// Take the session's data carrier away. Until it is back, each OPEN is
    /// refused `OwnerNotReady`, as in a data recovery.
    pub(crate) async fn take_carrier_for_test(&self, key: SessionKey) -> CarrierForTest {
        self.mutate_for_test(move |actor| {
            let session = actor.sessions.get_mut(&key.scope()).expect("session");
            CarrierForTest(session.active_carrier.take().expect("an active carrier"))
        })
        .await
    }

    pub(crate) async fn return_carrier_for_test(&self, key: SessionKey, carrier: CarrierForTest) {
        self.mutate_for_test(move |actor| {
            let session = actor.sessions.get_mut(&key.scope()).expect("session");
            session.active_carrier = Some(carrier.0);
        })
        .await;
    }

    /// The room that the queued messages of a session take.
    pub(crate) async fn queue_budget_for_test(&self, key: SessionKey) -> QueueBudget {
        self.mutate_for_test(move |actor| {
            let session = actor.sessions.get(&key.scope()).expect("session");
            session.queue_budget.clone()
        })
        .await
    }

    /// Make the actor stop because of a fault of its own.
    pub(crate) async fn fail_for_test(&self, panic: bool) {
        self.mutate_for_test(move |actor| {
            if panic {
                actor
                    .background_tasks
                    .spawn(async { panic!("a background task fails, as the test asks") });
            } else {
                actor
                    .terminal_cleanup_overflowed
                    .store(true, Ordering::Release);
                actor.terminal_cleanup_notify.notify_one();
            }
        })
        .await;
    }

    /// Stop the relay as a listener that ended by itself does.
    pub(crate) fn fail_elsewhere_for_test(&self) {
        self.fault.cancel();
        self.cancel.cancel();
    }

    /// Let a background task panic, but only once the actor is stopping and
    /// has closed its sessions.
    pub(crate) async fn fail_while_stopping_for_test(&self) {
        self.mutate_for_test(move |actor| {
            let shutdown = actor.options.shutdown.clone();
            actor.background_tasks.spawn(async move {
                shutdown.cancelled().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                panic!("a background task fails, as the test asks")
            });
        })
        .await;
    }

    /// Ask to be told once everything queued before is written.
    pub(crate) async fn queue_barrier_for_test(&self, key: SessionKey) -> oneshot::Receiver<()> {
        self.mutate_for_test(move |actor| {
            let session = actor.sessions.get(&key.scope()).expect("session");
            let tx = session.data_tx().expect("an active carrier");
            let (done, written) = oneshot::channel();
            tx.try_send(DataOutbound::Barrier(done)).expect("room");
            written
        })
        .await
    }

    /// Queue data frames for the session's exit as an admitted call would.
    /// Returns how many of them its socket has not taken yet.
    pub(crate) async fn queue_data_for_test(&self, key: SessionKey, frames: Vec<Vec<u8>>) -> usize {
        self.mutate_for_test(move |actor| {
            let session = actor.sessions.get(&key.scope()).expect("session");
            let tx = session.data_tx().expect("an active carrier");
            for frame in frames {
                queue_data(tx, &session.queue_budget, frame).expect("room in the queue");
            }
            data_occupancy(tx).in_use
        })
        .await
    }

    /// Keep the actor from taking commands and fill its mailbox, so that the
    /// next one waits for room. Dropping the returned sender stops the relay
    /// as planned. Blocks a thread meanwhile.
    #[cfg(feature = "http3")]
    pub(crate) async fn stop_behind_a_full_mailbox_for_test(&self) -> std::sync::mpsc::Sender<()> {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (entered, blocked) = oneshot::channel();
        self.tx
            .send(Command::TestMutate(Box::new(move |actor| {
                let _ = entered.send(());
                let _ = held.recv();
                actor.options.shutdown.cancel();
            })))
            .await
            .expect("actor accepts the test mutation");
        blocked.await.expect("the actor is held");
        while self
            .tx
            .try_send(Command::TestMutate(Box::new(|_| {})))
            .is_ok()
        {}
        release
    }

    pub(super) async fn mutate_for_test<T: Send + 'static>(
        &self,
        mutate: impl FnOnce(&mut RelayActor) -> T + Send + 'static,
    ) -> T {
        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(Command::TestMutate(Box::new(move |actor| {
                let _ = done_tx.send(mutate(actor));
            })))
            .await
            .expect("actor accepts the test mutation");
        done_rx.await.expect("the mutation ran")
    }
}

/// A data carrier that a route test took from its session.
#[cfg(test)]
pub(crate) struct CarrierForTest(pub(super) DataCarrier);

impl RelayHandle {
    /// This process's view of its node's boot fence (task row M6-C40).
    #[must_use]
    pub fn node_fence(&self) -> Arc<crate::node_fence::NodeFence> {
        Arc::clone(&self.node_fence)
    }

    pub(crate) fn spawn(options: RelayOptions, catalog: SharedCatalog) -> Self {
        let node_fence = crate::node_fence::NodeFence::new(
            &options.deployment_incarnation,
            &options.node_id,
            &options.boot_id,
        );
        Self::spawn_with_node_fence(options, catalog, node_fence)
    }

    /// [`Self::spawn`] with the fence state the caller already took the
    /// node's fence with (task row M6-C40).
    pub(crate) fn spawn_with_node_fence(
        options: RelayOptions,
        catalog: SharedCatalog,
        node_fence: Arc<crate::node_fence::NodeFence>,
    ) -> Self {
        let capacity = options.limits.max_queue_messages.max(32);
        let (tx, rx) = mpsc::channel(capacity);
        let (terminal_cleanup_tx, terminal_cleanup_rx) =
            mpsc::channel(terminal_cleanup_capacity(&options.limits));
        let terminal_cleanup = TerminalCleanupDispatcher::new(terminal_cleanup_tx);
        // The owner cleanup worker has its own refusal flag: a refused owner
        // release is left to lease expiry and never raises the terminal
        // cleanup overflow signal that shuts the relay down (task row
        // M6-C186).
        let (owner_backlog, owner_backlog_drain) =
            OwnerBacklog::new(options.limits.max_devices.max(CLEANUP_QUEUE_CAPACITY));
        let owner_backlog_notify = Arc::new(Notify::new());
        let runtime = tokio::runtime::Handle::current();
        let cleanup = CleanupWorker::spawn_with_backlog(
            &runtime,
            catalog.clone(),
            owner_backlog.clone(),
            owner_backlog_notify.clone(),
        );
        let actor_cancel = options.shutdown.clone();
        let maintenance_cancel = options.shutdown.clone();
        let actor_completion = ActorCompletion::default();
        let maintenance_completion = ActorCompletion::default();
        let background_failure = Arc::new(AtomicBool::new(false));
        let fault = CancellationToken::new();
        let owner_release_complete = Arc::new(AtomicBool::new(false));
        let consumer_chunk_reads = Arc::new(AtomicU64::new(0));
        let claim_handoffs = ClaimHandoffs::default();
        #[cfg(test)]
        let parked_claims = claim_handoffs.parked.clone();
        // The actor alone owns the parked claims and the backlog's draining
        // half; its supervisor inherits both when the actor is dropped.
        let (cleanup_state, cleanup_bequest) = ActorCleanupBequest::new(ActorCleanupState {
            claims: claim_handoffs,
            backlog: owner_backlog_drain,
        });
        let stranded_claims =
            StrandedClaimRelease::new(cleanup_bequest, &owner_backlog, catalog.clone());
        let actor_load = Arc::new(ActorLoad::default());
        let maintenance_tick_pending = Arc::new(AtomicBool::new(false));
        let actor_completion_on_drop = CompletionOnDrop::actor(actor_completion.clone());
        let maintenance_completion_on_drop =
            CompletionOnDrop::maintenance(maintenance_completion.clone());
        let mut handle = Self {
            tx: tx.clone(),
            actor_load: actor_load.clone(),
            drain: Arc::default(),
            cancel: options.shutdown.clone(),
            terminal_cleanup: terminal_cleanup.clone(),
            consumer_chunk_reads: consumer_chunk_reads.clone(),
            consumer_write_diagnostics: ConsumerWriteDiagnostics::default(),
            peer_transport_diagnostics: PeerTransportDiagnostics::default(),
            peer_consumer_diagnostics: PeerConsumerDiagnostics::default(),
            peer_fault_diagnostics: PeerFaultDiagnostics::default(),
            http_forward_diagnostics: HttpForwardDiagnostics::default(),
            http_hop_aggregates: crate::http::forward::HopAggregates::default(),
            exit_counts: Arc::default(),
            actor_completion: actor_completion.clone(),
            maintenance_completion: maintenance_completion.clone(),
            background_failure: background_failure.clone(),
            fault: fault.clone(),
            owner_release_complete: owner_release_complete.clone(),
            candidate_attach_readiness: watch::channel(None).0,
            node_fence: node_fence.clone(),
            actor_task: None,
            maintenance_task: None,
            #[cfg(test)]
            parked_claims,
            #[cfg(test)]
            owner_backlog: owner_backlog.clone(),
        };
        if options
            .cluster
            .as_ref()
            .is_some_and(|cluster| cluster.leave_seconds != 0)
        {
            handle.http_hop_aggregates.track_responses();
        }
        let wide_credit = http_stream::WideCredit::new(options.limits.http_wide_credit_mib);
        if options.limits.http_body_zstd {
            let switch = handle.http_forward_diagnostics.body_zstd().busy();
            let max_percent = options.limits.http_body_zstd_max_busy_percent;
            switch.watch(max_percent, options.shutdown.clone());
        }
        let actor = RelayActor {
            local_tickets: cfg!(feature = "relay-local-tickets"),
            #[cfg(test)]
            dispatch_race_delay: None,
            options,
            catalog,
            command_tx: tx.clone(),
            rx,
            terminal_cleanup_rx,
            terminal_cleanup_overflowed: terminal_cleanup.overflowed.clone(),
            draining: Vec::new(),
            fault: fault.clone(),
            terminal_cleanup_notify: terminal_cleanup.notify.clone(),
            sessions: IssuedMap::default(),
            active_sessions_by_user: HashMap::new(),
            connector_rejected_tenants: Default::default(),
            registering: IssuedSet::default(),
            pending_registering: BTreeSet::new(),
            tickets: HashMap::new(),
            grant_digests: Default::default(),
            owner_forgets: IssuedMap::default(),
            principal_watches: IssuedMap::default(),
            lifetime_application_dispatches: 0,
            control_registration_conflicts: 0,
            maintenance_backlog: MaintenanceBacklog::default(),
            maintenance_in_flight: 0,
            held_checks: Default::default(),
            renewal_repeat_turns: Arc::new(tokio::sync::Semaphore::new(
                renewal_repeat::REPEATS_IN_FLIGHT,
            )),
            admission_turns: Arc::default(),
            maintenance_cursor: None,
            pause_watch: Default::default(),
            device_watch: Default::default(),
            rotation_deadline_events: VecDeque::new(),
            owner_unregister_events: VecDeque::new(),
            session_terminal_events: VecDeque::new(),
            stream_terminal_events: VecDeque::new(),
            stream_terminal_receipt_events: VecDeque::new(),
            consumer_chunk_reads,
            consumer_write_diagnostics: handle.consumer_write_diagnostics.clone(),
            peer_transport_diagnostics: handle.peer_transport_diagnostics.clone(),
            peer_consumer_diagnostics: handle.peer_consumer_diagnostics.clone(),
            peer_fault_diagnostics: handle.peer_fault_diagnostics.clone(),
            http_forward_diagnostics: handle.http_forward_diagnostics.clone(),
            http_owner_records: OwnerRecords::default(),
            wide_credit,
            http_maintenance: HttpMaintenance::default(),
            due_readers: Default::default(),
            cleanup: Some(cleanup),
            owner_backlog,
            owner_backlog_notify,
            cleanup_state,
            background_tasks: JoinSet::new(),
            background_failure,
            owner_release_complete,
            maintenance_tick_pending: maintenance_tick_pending.clone(),
            lifecycle: ActorLifecycle::Running,
            leaving: None,
            drain: handle.drain.clone(),
            freeze_hold: freeze_hold::FreezeHold::default(),
            deadline_wakes: deadline_wake::DeadlineWakes::default(),
            scheduled_rotation_refill: fleet_rotation::ScheduledRotationRefill::default(),
            rotation_phase_allocator: fleet_rotation::InitialRotationPhaseAllocator::default(),
            candidate_attach_readiness: handle.candidate_attach_readiness.clone(),
            node_fence,
            scheduled_rotations_deferred: 0,
            candidate_failure_reports: CandidateFailureReports::default(),
            warm_fleet: warm::WarmFleet::default(),
            freeze_times: RotationFreezeTimes::default(),
            #[cfg(test)]
            preparing_scan_sessions: 0,
            actor_load,
        };
        // Keep the actor failure boundary attached to the relay-wide
        // cancellation token.  A panic in the actor must not leave listener
        // tasks serving with no owner for their state.
        let supervisor = ActorSupervisor {
            run: Box::pin(actor.run()),
            stranded_claims,
            completion: actor_completion_on_drop,
        };
        handle.actor_task = Some(SupervisedTask::spawn(&runtime, async move {
            // Bound so that, whenever this task is dropped, the actor goes
            // first (bequeathing its cleanup state), then the release that
            // inherits it, then the completion record: locals drop in
            // reverse order of binding.
            let ActorSupervisor {
                completion,
                mut stranded_claims,
                run,
            } = supervisor;
            let failed = AssertUnwindSafe(run).catch_unwind().await.is_err();
            // Any actor termination leaves the listener pair without an
            // owner, including a normal explicit shutdown or a terminal
            // cleanup overflow.  Propagate it to every relay task.
            actor_cancel.cancel();
            completion.completion.mark_done(failed);
            // A registration result stranded in the ended actor's channel
            // still holds a committed owner claim (task row M6-C170).  Release
            // it now rather than leave it fenced until its lease expires.
            // After `mark_done`, so no reply wait is held up by catalog I/O;
            // `shutdown()` waits for this task to exit, so it returns only
            // after this.
            stranded_claims.release().await;
        }));
        // The ticker sends on a clone taken before the tasks are recorded,
        // so it holds no reference to either task.
        let ticker_tx = handle.tx.clone();
        let ticker_tick_pending = maintenance_tick_pending;
        let maintenance_shared_cancel = maintenance_cancel.clone();
        handle.maintenance_task = Some(SupervisedTask::spawn(&runtime, async move {
            let completion = maintenance_completion_on_drop;
            let failed = AssertUnwindSafe(async move {
                let mut interval = tokio::time::interval(MAINTENANCE_TICK);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = maintenance_cancel.cancelled() => break,
                        _ = interval.tick() => {}
                    }
                    tokio::select! {
                        _ = maintenance_cancel.cancelled() => break,
                        running = queue_maintenance_tick(&ticker_tx, &ticker_tick_pending) => {
                            if !running {
                                break;
                            }
                        }
                    }
                }
            })
            .catch_unwind()
            .await
            .is_err();
            if failed && !maintenance_shared_cancel.is_cancelled() {
                fault.cancel();
                maintenance_shared_cancel.cancel();
            }
            completion.completion.mark_done(failed);
        }));
        handle
    }

    /// Install the readiness of this relay's device data route (task row
    /// E1-34; [`CandidateAttachReadiness`]).  Called where the device routes
    /// are built with a peer runtime, so every relay that refuses device
    /// sockets while unready also defers on the same reading; there is no
    /// second place to remember.
    ///
    /// This cannot fail and does not wait: the reader is published on a
    /// watch the actor reads, not sent through the bounded command queue, so
    /// a busy actor cannot lose it and there is no fallback to count.  The
    /// actor sees it on its next policy tick.
    pub(crate) fn install_candidate_attach_readiness(&self, readiness: CandidateAttachReadiness) {
        self.candidate_attach_readiness
            .send_replace(Some(readiness));
    }

    /// What the installed reader says now, or `None` when none is installed.
    #[cfg(test)]
    pub(crate) async fn candidate_attach_reading_for_test(&self) -> Option<bool> {
        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(Command::TestMutate(Box::new(move |actor| {
                let reader = actor.candidate_attach_readiness.borrow().clone();
                let _ = done_tx.send(reader.map(|ready| ready()));
            })))
            .await
            .expect("actor accepts the test mutation");
        done_rx.await.expect("the reading was taken")
    }

    /// Wait for one command's reply, bounded by the actor's own completion
    /// (task row M6-C162; see [`ActorCompletion::reply`]).
    /// The answer to an admission that has a place in the cleanup queue.
    pub(super) async fn admitted<R: Admitted>(
        &self,
        receiver: oneshot::Receiver<Result<R, RelayError>>,
        place: CleanupPlace,
        admission: Option<PeerAdmissionCancellation>,
    ) -> Result<R, RelayError> {
        let mut waiting = Waiting {
            handle: self,
            receiver,
            place: Some(place),
            admission,
        };
        let reply = self.actor_completion.reply(&mut waiting.receiver).await;
        let mut admitted = reply.ok_or(RelayError::Shutdown)??;
        admitted.set_place(waiting.place.take());
        Ok(admitted)
    }

    pub(super) async fn reply<T>(&self, mut receiver: oneshot::Receiver<T>) -> Option<T> {
        self.actor_completion.reply(&mut receiver).await
    }

    /// Wait for an outstanding HTTP stream read submitted by
    /// [`Self::begin_read_http_stream`], bounded by the actor's completion.
    /// The receiver is borrowed so a dropped wait keeps the read outstanding.
    pub(crate) async fn http_read_reply(
        &self,
        receiver: &mut oneshot::Receiver<HttpRead>,
    ) -> Option<HttpRead> {
        self.actor_completion.reply(receiver).await
    }

    /// A place in the actor's queue for a socket or stream that it is about
    /// to be asked to admit.
    pub(crate) fn cleanup_place(&self, refusal: RelayError) -> Result<CleanupPlace, RelayError> {
        self.terminal_cleanup.place().ok_or_else(|| {
            if self.terminal_cleanup.tx.is_closed() {
                RelayError::Shutdown
            } else {
                refusal
            }
        })
    }

    pub(crate) fn control_cleanup_guard(
        &self,
        key: SessionKey,
        place: Option<CleanupPlace>,
    ) -> TerminalCleanupGuard {
        self.terminal_cleanup
            .guard(TerminalCleanup::Control(key), place, None)
    }

    pub(crate) fn data_cleanup_guard(
        &self,
        carrier: CarrierKey,
        place: Option<CleanupPlace>,
    ) -> TerminalCleanupGuard {
        self.terminal_cleanup
            .guard(TerminalCleanup::Data(carrier), place, None)
    }

    /// Guard one admitted echo stream.  Forwarded consumer streams pass their
    /// membership admission edge so a handler dropped at that edge still
    /// records the typed first cause; local public streams pass `None`.
    pub(crate) fn echo_cleanup_guard(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        place: Option<CleanupPlace>,
        admission: Option<PeerAdmissionCancellation>,
    ) -> TerminalCleanupGuard {
        self.terminal_cleanup.guard(
            TerminalCleanup::EchoStream {
                key,
                stream_id,
                operation_id,
                cause: None,
                peer_admission: PeerAdmissionAtClose::LiveOrLocal,
            },
            place,
            admission,
        )
    }

    pub(crate) async fn register_control(
        &self,
        identity: TlsIdentity,
        hello: ControlMessage,
    ) -> Result<ControlRegistration, RelayError> {
        let place = self.cleanup_place(RelayError::Overloaded("too many ended sockets"))?;
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::RegisterControl {
                identity: Box::new(identity),
                hello: Box::new(hello),
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.admitted(receiver, place, None).await
    }

    /// Register a device control stream that arrived through an authenticated
    /// relay peer. The caller has already validated the device certificate
    /// context against the owner envelope and supplies the catalog identity;
    /// no synthetic TLS identity is constructed.
    pub(crate) async fn register_forwarded_control(
        &self,
        device: DeviceIdentity,
        spki: String,
        hello: Hello,
    ) -> Result<ControlRegistration, RelayError> {
        let place = self.cleanup_place(RelayError::Overloaded("too many ended sockets"))?;
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::RegisterForwardedControl {
                device: Box::new(device),
                spki,
                hello: Box::new(hello),
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.admitted(receiver, place, None).await
    }

    pub(crate) async fn attach_data(
        &self,
        identity: TlsIdentity,
        ticket: String,
        path: DataPath,
    ) -> Result<DataRegistration, RelayError> {
        let place = self.cleanup_place(RelayError::Overloaded("too many ended sockets"))?;
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::AttachData {
                identity: Box::new(identity),
                ticket,
                path,
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.admitted(receiver, place, None).await
    }

    /// Attach a data carrier whose device TLS session terminated at another
    /// relay. The owner still consumes the same one-use ticket and checks the
    /// catalog identity before installing the carrier.
    pub(crate) async fn attach_forwarded_data(
        &self,
        device: DeviceIdentity,
        spki: String,
        ticket: String,
    ) -> Result<DataRegistration, RelayError> {
        let place = self.cleanup_place(RelayError::Overloaded("too many ended sockets"))?;
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::AttachForwardedData {
                device: Box::new(device),
                spki,
                ticket,
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.admitted(receiver, place, None).await
    }

    /// Queue one command once the mailbox has a place for it.
    ///
    /// `mpsc::Sender::send` keeps room for the largest [`Command`] several
    /// times over, and a socket task keeps room for its largest wait as long
    /// as it lives. This keeps only what `command` holds.
    #[allow(clippy::manual_async_fn)] // An async fn would keep `command` twice.
    pub(super) fn queue<'a>(
        &'a self,
        command: impl FnOnce() -> Command + Send + 'a,
    ) -> impl Future<Output = Result<(), RelayError>> + Send + 'a {
        async move {
            let place = self.tx.reserve().await.map_err(|_| RelayError::Shutdown)?;
            place.send(command());
            Ok(())
        }
    }

    pub(crate) fn inbound_control(
        &self,
        key: SessionKey,
        message: ControlMessage,
    ) -> impl Future<Output = Result<(), RelayError>> + Send + '_ {
        self.queue(move || Command::InboundControl {
            key,
            message: Box::new(message),
        })
    }

    pub(crate) fn inbound_data(
        &self,
        carrier: impl Into<Arc<CarrierKey>>,
        bytes: impl AsRef<[u8]>,
    ) -> impl Future<Output = Result<(), RelayError>> + Send + '_ {
        let (carrier, prepared) = (carrier.into(), prepare_carrier_data(bytes));
        self.queue(move || Command::InboundData { carrier, prepared })
    }

    pub(crate) fn inbound_data_owned(
        &self,
        carrier: impl Into<Arc<CarrierKey>>,
        bytes: bytes::Bytes,
    ) -> impl Future<Output = Result<(), RelayError>> + Send + '_ {
        let (carrier, prepared) = (carrier.into(), prepare_carrier_data_owned(bytes));
        self.queue(move || Command::InboundData { carrier, prepared })
    }

    /// Hand over what a carrier's socket had ready at once. The caller bounds
    /// it by [`InboundBatch`].
    pub(crate) fn inbound_frames(
        &self,
        carrier: impl Into<Arc<CarrierKey>>,
        batch: InboundBatch,
    ) -> impl Future<Output = Result<(), RelayError>> + Send + '_ {
        let (carrier, frames) = (carrier.into(), batch.frames);
        self.queue(move || Command::InboundFrames { carrier, frames })
    }

    pub(crate) async fn disconnect_control(&self, key: SessionKey) -> bool {
        self.tx.send(Command::DisconnectControl(key)).await.is_ok()
    }

    /// Called by the FIFO writer after sending every earlier frame.
    pub(crate) fn complete_writer_barrier(&self, carrier: &CarrierKey, done: oneshot::Sender<()>) {
        signal_writer_barrier(&self.tx, carrier, done);
    }

    /// Tell the actor that a candidate's ramps have finished. A full mailbox
    /// must not stall the socket task; the maintenance tick finds out too.
    pub(crate) fn warm_ready(&self, carrier: &CarrierKey) {
        let _ = self.tx.try_send(Command::WarmReady(carrier.clone()));
    }

    pub(crate) async fn disconnect_data(&self, carrier: CarrierKey) -> bool {
        self.tx.send(Command::DisconnectData(carrier)).await.is_ok()
    }

    pub(crate) async fn open_echo_stream(
        &self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: GrantSnapshot,
        consumer_expires_at: chrono::DateTime<Utc>,
    ) -> Result<ConsumerStreamRegistration, RelayError> {
        self.open_echo_stream_inner(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            None,
        )
        .await
    }

    pub(crate) async fn open_forwarded_echo_stream(
        &self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: GrantSnapshot,
        consumer_expires_at: chrono::DateTime<Utc>,
        peer: (String, Option<PeerAdmissionCancellation>),
    ) -> Result<ConsumerStreamRegistration, RelayError> {
        self.open_echo_stream_inner(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            Some(peer),
        )
        .await
    }

    pub(super) async fn open_echo_stream_inner(
        &self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: GrantSnapshot,
        consumer_expires_at: chrono::DateTime<Utc>,
        peer: Option<(String, Option<PeerAdmissionCancellation>)>,
    ) -> Result<ConsumerStreamRegistration, RelayError> {
        let (request_id, admission) = match peer {
            Some((request_id, admission)) => (Some(request_id), admission),
            None => (None, None),
        };
        let place = self.cleanup_place(RelayError::StreamLimit)?;
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::OpenEchoStream {
                consumer,
                device_id,
                service_id,
                context: Box::new(StreamOpenContext {
                    grant,
                    admission: admission.clone(),
                }),
                consumer_expires_at,
                request_id,
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.admitted(receiver, place, admission).await
    }

    pub(crate) async fn write_echo_stream(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, EchoOutcome> {
        self.write_echo_stream_body(
            StreamWriteTarget::Owned(key, stream_id, operation_id),
            StreamWriteBody::Vector(body),
        )
        .await
    }

    pub(crate) async fn write_echo_record(
        &self,
        registration: &Arc<ConsumerStreamRegistration>,
        record: ConsumerRecord,
    ) -> Result<Vec<u8>, EchoOutcome> {
        // Both the local and forwarded ingress poll this future together
        // with stream closure and expiry. Dropping it releases the turn.
        let window = registration
            .echo_window
            .as_ref()
            .expect("echo registration");
        let len = record.body().len();
        let send = self.write_echo_stream_body(
            StreamWriteTarget::Echo(Arc::clone(registration)),
            StreamWriteBody::Echo(record),
        );
        // Pace a borrowed operation so the timeout and both send paths
        // share one copy of the pending mailbox write.
        window.pace(len, std::pin::pin!(send)).await
    }

    async fn write_echo_stream_body(
        &self,
        target: StreamWriteTarget,
        body: StreamWriteBody,
    ) -> Result<Vec<u8>, EchoOutcome> {
        // A socket can remain parked here under pressure. Reserve first:
        // its future need not store the entire command or a reply allocation
        // while waiting for an actor mailbox slot.
        let permit = self.tx.reserve().await.map_err(|_| EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_UNAVAILABLE",
            execution: "not_dispatched",
        })?;
        let (response, receiver) = oneshot::channel();
        permit.send(Command::WriteEchoStream {
            target,
            body,
            response: response.into(),
        });
        self.reply(receiver).await.ok_or(EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_INTERRUPTED",
            execution: "unknown",
        })?
    }

    /// Task row M3-16: watch `consumer`'s authorization for `service_id` on
    /// the device session `key`.  When the grant is revoked, the owner sends
    /// the device `PRINCIPAL_SESSIONS_END` naming that consumer's opaque
    /// principal binding, so the export ends the consumer's protocol
    /// sessions instead of leaving them to idle expiry.  Best-effort: a full
    /// command queue drops the watch, never the exchange.
    pub(crate) fn watch_principal_sessions(
        &self,
        key: SessionKey,
        consumer: AuthenticatedConsumer,
        service_id: Uuid,
        tenant_id: Uuid,
    ) {
        let _ = self.tx.try_send(Command::WatchPrincipalSessions {
            key,
            consumer,
            service_id,
            tenant_id,
        });
    }

    /// Admit one `http-forward/1` logical stream.  `request_id` is the peer
    /// request identity when the consumer arrived through another relay.
    /// `allow_body_zstd` only permits BODY_ZSTD records: the registration
    /// says whether this stream uses them.
    #[allow(
        clippy::too_many_arguments,
        reason = "the actor re-validates each of these; a struct would hide which"
    )]
    pub(crate) async fn open_http_stream(
        &self,
        mut consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        mut grant: GrantSnapshot,
        consumer_expires_at: chrono::DateTime<Utc>,
        route: HttpRoute<'_>,
        allow_body_zstd: bool,
    ) -> Result<HttpStreamRegistration, RelayError> {
        let (mut request_id, opening, admission, mut dispatch) = match route {
            HttpRoute::Local(kind) => (None, kind, None, None),
            HttpRoute::ObservedLocal(kind, dispatch) => (None, kind, None, Some(dispatch)),
            HttpRoute::Forwarded(id, kind, edge) => (Some(id), kind, edge, None),
        };
        let mut expected = None;
        let mut wait_deadline = None;
        loop {
            // One for each time it asks: it holds none while it waits below.
            let place = self.cleanup_place(RelayError::StreamLimit)?;
            let (response, receiver) = oneshot::channel();
            self.tx
                .send(Command::OpenHttpStream {
                    consumer,
                    device_id,
                    service_id,
                    context: Box::new(StreamOpenContext {
                        grant,
                        admission: admission.clone(),
                    }),
                    consumer_expires_at,
                    request_id,
                    expected,
                    opening,
                    allow_body_zstd,
                    response,
                })
                .await
                .map_err(|_| RelayError::Shutdown)?;
            // No suspension between sending to the actor and marking it.
            // A cancelled mpsc send waiting for capacity submitted nothing.
            if let Some(progress) = dispatch.as_deref_mut() {
                *progress = HttpDispatch::Submitted;
            }
            // Each attempt can deliver an unread registration, including
            // the one made after a capacity wait on the same peer request.
            let wait = match self.admitted(receiver, place, admission.clone()).await? {
                HttpAdmission::Admitted(stream) => return Ok(*stream),
                HttpAdmission::Wait(wait) => *wait,
            };
            if let Some(progress) = dispatch.as_deref_mut() {
                *progress = HttpDispatch::Preparing;
            }
            // No OPEN, stream ID or body has been dispatched. Wait off
            // the actor with a single bound even if another caller takes
            // the free slot. Recheck the same session and normal grants.
            let deadline = *wait_deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(1));
            tokio::select! {
                biased;
                () = self.actor_completion.wait() => return Err(RelayError::Shutdown),
                () = self.cancel.cancelled() => return Err(RelayError::Shutdown),
                () = tokio::time::sleep_until(deadline) => return Err(RelayError::StreamLimit),
                () = wait.capacity_available() => {}
            }
            expected = Some(Box::new(wait.session));
            consumer = wait.consumer;
            grant = wait.grant;
            request_id = wait.request_id;
        }
    }

    /// Admit one filesystem 9P logical stream.
    ///
    /// The same carrier as `open_http_stream`, and every later operation on the
    /// stream — write, read, finish, reset, close — is shared with it. What
    /// differs is that the OPEN requires the filesystem grant operation, names
    /// the filesystem adapter, and carries the bounded capability list the
    /// device's provider enforces primitives against.
    #[allow(
        clippy::too_many_arguments,
        reason = "the filesystem admission carries exactly the http-forward one's arguments plus \
                  the capability list the device's provider enforces primitives against; grouping \
                  them into a struct would hide which of them the actor re-validates"
    )]
    pub(crate) async fn open_fs_stream(
        &self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: GrantSnapshot,
        consumer_expires_at: chrono::DateTime<Utc>,
        peer: Option<(String, Option<PeerAdmissionCancellation>)>,
        capabilities: String,
    ) -> Result<HttpStreamRegistration, RelayError> {
        let (request_id, admission) = match peer {
            Some((id, edge)) => (Some(id), edge),
            None => (None, None),
        };
        let place = self.cleanup_place(RelayError::StreamLimit)?;
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::OpenFsStream {
                consumer,
                device_id,
                service_id,
                context: Box::new(StreamOpenContext {
                    grant,
                    admission: admission.clone(),
                }),
                consumer_expires_at,
                request_id,
                capabilities,
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.admitted(receiver, place, admission).await
    }

    /// The pump owns at most one unaccepted DATA chunk. Only the owner actor
    /// can return it for lack of space, before any sequence or replay change.
    /// Losing a reply after dispatch is always an unknown outcome.
    /// A successful DATA with a refused FIN returns Ok(false). Only a DATA
    /// failure triggers the writer's refusal RESET.
    pub(crate) async fn write_http_stream(
        &self,
        session: &SessionKey,
        stream_id: u64,
        operation: &str,
        mut body: Vec<u8>,
        finish: bool,
    ) -> Result<bool, EchoOutcome> {
        let mut key = session.clone();
        let mut operation_id = operation.to_owned();
        loop {
            let (response, receiver) = oneshot::channel();
            self.tx
                .send(Command::WriteEchoStream {
                    target: StreamWriteTarget::Owned(key, stream_id, operation_id),
                    body: StreamWriteBody::Vector(body),
                    response: if finish {
                        StreamWriteReply::HttpLast(response)
                    } else {
                        StreamWriteReply::Http(response)
                    },
                })
                .await
                .map_err(|_| EchoOutcome::Failure {
                    code: "REVERSE_CHANNEL_UNAVAILABLE",
                    execution: "not_dispatched",
                })?;
            let interrupted = || EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_INTERRUPTED",
                execution: "unknown",
            };
            match self.reply(receiver).await.ok_or_else(interrupted)?? {
                HttpWrite::Finished(queued) => return Ok(queued),
                HttpWrite::Accepted if finish => {
                    // A busy writer kept its ordinary maintenance turn
                    // between DATA and FIN. Never resubmit the DATA.
                    return Ok(self
                        .finish_http_stream(session.clone(), stream_id, operation.to_owned())
                        .await);
                }
                HttpWrite::Accepted => return Ok(true),
                HttpWrite::Waiting(wait) => {
                    tokio::select! {
                        biased;
                        () = self.actor_completion.wait() => return Err(interrupted()),
                        ready = wait.writable() => if !ready {
                            return Err(interrupted());
                        },
                    }
                    // Go through the same stream, grant, freeze and credit
                    // checks again. A wake never conveys a reservation.
                    key = wait.key;
                    operation_id = wait.operation_id;
                    body = wait.body;
                }
            }
        }
    }

    /// Submit one ordered HTTP stream read and return its reply receiver.
    /// Dropping this future before it resolves submits nothing; once it
    /// resolves the caller owns the receiver, so an outstanding read survives
    /// the caller's own cancellation.  `None` means the actor is gone.
    pub(crate) async fn begin_read_http_stream(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
    ) -> Option<oneshot::Receiver<HttpRead>> {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::ReadHttpStream {
                key,
                stream_id,
                operation_id,
                response,
            })
            .await
            .ok()?;
        Some(receiver)
    }

    /// Queue the owner's FIN on an HTTP stream.
    pub(crate) async fn finish_http_stream(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
    ) -> bool {
        let (response, receiver) = oneshot::channel();
        if self
            .tx
            .send(Command::FinishHttpStream {
                key,
                stream_id,
                operation_id,
                response,
            })
            .await
            .is_err()
        {
            return false;
        }
        self.reply(receiver).await.unwrap_or(false)
    }

    /// Ask for more reply credit. This is only a hint: a busy actor or a
    /// session without the capability keeps the ordinary window.
    pub(crate) fn grow_http_response(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        declared: u64,
    ) {
        let _ = self.tx.try_send(Command::GrowHttpResponse {
            key,
            stream_id,
            operation_id,
            declared,
        });
    }

    /// Queue the owner's RESET on an HTTP stream.
    pub(crate) async fn reset_http_stream(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        reason: u16,
    ) -> bool {
        let (response, receiver) = oneshot::channel();
        if self
            .tx
            .send(Command::ResetHttpStream {
                key,
                stream_id,
                operation_id,
                reason,
                response,
            })
            .await
            .is_err()
        {
            return false;
        }
        self.reply(receiver).await.unwrap_or(false)
    }

    /// The bounded HTTP forwarding diagnostics shared by every hop on this
    /// relay.
    pub(crate) fn http_forward_diagnostics(&self) -> &HttpForwardDiagnostics {
        &self.http_forward_diagnostics
    }

    pub(crate) fn exit_counts(&self) -> &std::sync::OnceLock<Arc<crate::http::ScopedAdmission>> {
        &self.exit_counts
    }

    /// The per-peer aggregate bounds shared by this relay's HTTP peer hops.
    pub(crate) fn http_hop_aggregates(&self) -> &crate::http::forward::HopAggregates {
        &self.http_hop_aggregates
    }

    /// Close one consumer stream, carrying the typed first cause the calling
    /// handler proved at its own exit. `None` leaves the classification to
    /// the actor's close site, which owns the queue and credit facts.
    pub(crate) async fn close_echo_stream_with_cause(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        cause: Option<StreamTerminalCause>,
    ) -> bool {
        self.close_forwarded_echo_stream(
            key,
            stream_id,
            operation_id,
            cause,
            PeerAdmissionAtClose::LiveOrLocal,
        )
        .await
    }

    /// [`Self::close_echo_stream_with_cause`] for the owner side of a
    /// forwarded stream, which also says whether the forwarding peer's
    /// admission was still live at its exit.
    pub(crate) async fn close_forwarded_echo_stream(
        &self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        cause: Option<StreamTerminalCause>,
        peer_admission: PeerAdmissionAtClose,
    ) -> bool {
        let Ok(permit) = self.tx.reserve().await else {
            return false;
        };
        let (response, receiver) = oneshot::channel();
        permit.send(Command::CloseEchoStream {
            key,
            stream_id,
            operation_id,
            cause,
            peer_admission,
            response,
        });
        self.reply(receiver).await.unwrap_or(false)
    }

    /// Record a bounded timeout from an exact public consumer response-write
    /// callsite.  This remains an actor command so the snapshot observes the
    /// event in the same order as the stream's cleanup command.
    pub(crate) async fn record_consumer_response_timeout(&self, scope: ConsumerWriteScope) -> bool {
        let Ok(permit) = self.tx.reserve().await else {
            return false;
        };
        permit.send(Command::RecordConsumerResponseTimeout { scope });
        true
    }

    /// Record one authenticated owner-side `ConsumerChunk` synchronously.
    /// This is a shared diagnostic counter rather than an actor command so
    /// forwarding has no extra await, failure path, or mailbox pressure.
    pub(crate) fn record_consumer_chunk_read(&self) {
        self.consumer_chunk_reads.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one terminal observation for a forwarded device carrier without
    /// entering the actor mailbox.  The physical identity is copied before a
    /// session can be removed so a bounded failure snapshot survives cleanup.
    pub(crate) fn record_peer_transport_diagnostic(
        &self,
        device_id: Uuid,
        carrier: &CarrierKey,
        role: PeerTransportDiagnosticRole,
        outcome: PeerTransportDiagnosticOutcome,
    ) {
        self.peer_transport_diagnostics.record(
            device_id,
            tunnel_cluster_runtime::CarrierDiagnosticKey {
                session_id: &carrier.session.session_id,
                epoch: carrier.session.epoch,
                generation: carrier.generation,
                connection_id: &carrier.connection_id,
            },
            role,
            outcome,
        );
    }

    /// Record one terminal event on a forwarded consumer peer stream without
    /// entering the actor mailbox.  This route has no device carrier key, so
    /// it intentionally retains only the relay-local side and category.
    pub(crate) fn record_peer_consumer_diagnostic(
        &self,
        context: &PeerConsumerDiagnosticContext,
        role: PeerConsumerDiagnosticRole,
        outcome: PeerTransportDiagnosticOutcome,
        h3_code: Option<PeerConsumerDiagnosticH3Code>,
    ) {
        self.peer_consumer_diagnostics
            .record(context, role, outcome, h3_code);
    }

    /// Record one bounded peer stage/cause tuple for the request tracked by
    /// `observer`, at most once per observer, without entering the actor
    /// mailbox.  Callers invoke this before the owner state the tuple refers
    /// to is unregistered so the fault survives cleanup.
    pub(crate) fn record_peer_fault(&self, observer: &PeerFaultObserver, error: &PeerRuntimeError) {
        observer.record_error(&self.peer_fault_diagnostics, error);
    }

    /// Record an explicit peer stage/cause tuple that has no typed error, such
    /// as an owner-side admission refusal answered with a bounded status.
    pub(crate) fn record_peer_fault_tuple(
        &self,
        observer: &PeerFaultObserver,
        stage: PeerOpenDiagnosticStage,
        cause: PeerFaultCause,
    ) {
        observer.record_tuple(&self.peer_fault_diagnostics, stage, cause);
    }

    /// Record one bounded `(stage, cause)` closure tuple for a relay task
    /// body that has reached its ordinary lifecycle end.
    ///
    /// EC-061: callers invoke this *before* handing the close to the actor,
    /// so the tuple is on the shared diagnostic clock strictly before the
    /// owner unregister it refers to is stamped.  It does not enter the actor
    /// mailbox, take a session lock or perform I/O, so it cannot change when
    /// the task ends or what it emits on the wire; it is attribution only.
    pub(crate) fn record_task_closure(
        &self,
        scope: &TaskClosureScope,
        stage: TaskClosureStage,
        cause: TaskClosureCause,
    ) -> DiagnosticStamp {
        self.peer_fault_diagnostics
            .record_closure(scope, stage, cause)
    }

    /// Redacted diagnostics for an internal harness.  No route exposes this
    /// method; callers need a clone of the typed relay handle.
    pub async fn snapshot(&self) -> Result<RelaySnapshot, RelayError> {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::Snapshot { response })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.reply(receiver).await.ok_or(RelayError::Shutdown)
    }

    /// A bounded, payload-free status snapshot for an opt-in local operator
    /// endpoint. This caps both actor traversal and the returned row counts.
    pub async fn relay_status_snapshot(&self) -> Result<RelayStatusSnapshot, RelayError> {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::RelayStatusSnapshot { response })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.reply(receiver).await.ok_or(RelayError::Shutdown)
    }

    pub(crate) async fn metrics_snapshot(
        &self,
    ) -> Result<crate::metrics::ActorMetrics, RelayError> {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::MetricsSnapshot { response })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.reply(receiver).await.ok_or(RelayError::Shutdown)
    }

    /// Read whether `owner` still names a locally usable M2 HTTP session.
    /// This is only a group-selection hint; the eventual HTTP admission
    /// repeats the complete authorization and stream checks on the actor.
    pub(crate) async fn http_group_availability(
        &self,
        owner: tunnel_catalog::OwnerToken,
    ) -> Result<HttpGroupAvailability, RelayError> {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::HttpGroupMemberAvailability { owner, response })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.reply(receiver).await.ok_or(RelayError::Shutdown)
    }

    /// Whether the session behind `owner` is open here.  A relay that stops
    /// does not know, and its next step says so.
    pub(crate) async fn holds_session(&self, owner: OwnerToken) -> Custody {
        let (response, receiver) = oneshot::channel();
        let command = Command::HoldsSession { owner, response };
        if self.tx.send(command).await.is_err() {
            return Custody::Held;
        }
        self.reply(receiver).await.unwrap_or(Custody::Held)
    }

    /// Wait until this device can take an OPEN again, or has no session here.
    /// False if that did not happen before `deadline`. This reserves nothing,
    /// so the next OPEN can still be refused.
    pub(crate) async fn http_open_ready(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        deadline: tokio::time::Instant,
    ) -> bool {
        let scope = DeviceScope::new(tenant_id, device_id);
        let ready = async {
            let (response, receiver) = oneshot::channel();
            let command = Command::HttpOpenReady { scope, response };
            self.tx.send(command).await.ok()?;
            self.reply(receiver).await?.cancelled().await;
            Some(())
        };
        tokio::select! {
            biased;
            () = self.actor_completion.wait() => false,
            () = self.cancel.cancelled() => false,
            () = tokio::time::sleep_until(deadline) => false,
            ready = ready => ready.is_some(),
        }
    }

    /// Local authenticated ingress holds a permit until its transport exits.
    /// A carrier forwarded from another relay is counted at that ingress only.
    pub(crate) fn device_ingress_permits(&self) -> Arc<crate::http::DeviceIngressCounts> {
        Arc::clone(&self.actor_load.device_ingress_permits)
    }

    /// The actor's load counters and its command queue's occupancy, read
    /// without a round trip through the actor.
    pub(crate) fn actor_load(&self) -> ActorLoadSnapshot {
        let capacity = self.tx.max_capacity();
        let (device_ingress_permits, device_ingress_permits_high_water) =
            self.actor_load.device_ingress_permits.snapshot();
        ActorLoadSnapshot {
            device_ingress_permits,
            device_ingress_permits_high_water,
            commands: self.actor_load.commands.load(Ordering::Relaxed),
            busy_nanos: self.actor_load.busy_nanos.load(Ordering::Relaxed),
            queue_depth: u64::try_from(capacity.saturating_sub(self.tx.capacity()))
                .unwrap_or(u64::MAX),
            queue_capacity: u64::try_from(capacity).unwrap_or(u64::MAX),
            policy_ticks: self.actor_load.policy_ticks.load(Ordering::Relaxed),
            policy_tick_nanos: self.actor_load.policy_tick_nanos.load(Ordering::Relaxed),
            policy_tick_max_nanos: self
                .actor_load
                .policy_tick_max_nanos
                .load(Ordering::Relaxed),
            maintenance_due_dispatches: self
                .actor_load
                .maintenance_due_dispatches
                .load(Ordering::Relaxed),
            maintenance_identity_rechecks: self
                .actor_load
                .maintenance_identity_rechecks
                .load(Ordering::Relaxed),
            maintenance_identity_lookup_errors: self
                .actor_load
                .maintenance_identity_lookup_errors
                .load(Ordering::Relaxed),
            maintenance_identity_timeouts: self
                .actor_load
                .maintenance_identity_timeouts
                .load(Ordering::Relaxed),
            maintenance_renew_errors: self
                .actor_load
                .maintenance_renew_errors
                .load(Ordering::Relaxed),
            maintenance_unknown_owner_writes: self
                .actor_load
                .maintenance_unknown_owner_writes
                .load(Ordering::Relaxed),
            maintenance_unknown_owner_readbacks: self
                .actor_load
                .maintenance_unknown_owner_readbacks
                .load(Ordering::Relaxed),
            maintenance_authority_session_closures: self
                .actor_load
                .maintenance_authority_session_closures
                .load(Ordering::Relaxed),
            maintenance_oldest_confirmed_lease_age_millis: self
                .actor_load
                .maintenance_oldest_confirmed_lease_age_millis
                .load(Ordering::Relaxed),
            maintenance_queued: self.actor_load.maintenance_queued.load(Ordering::Relaxed),
            maintenance_in_flight: self
                .actor_load
                .maintenance_in_flight
                .load(Ordering::Relaxed),
            pauses: self.actor_load.pauses.load(Ordering::Relaxed),
            longest_pause_millis: self.actor_load.longest_pause_millis.load(Ordering::Relaxed),
            renewals_unanswered: self.actor_load.renewals_unanswered.load(Ordering::Relaxed),
            renewals_answered_late: self
                .actor_load
                .renewals_answered_late
                .load(Ordering::Relaxed),
        }
    }

    pub(crate) async fn dispatch_echo(
        &self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: GrantSnapshot,
        body: Vec<u8>,
        consumer_expires_at: chrono::DateTime<Utc>,
    ) -> Result<EchoOutcome, RelayError> {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::DispatchEcho {
                consumer,
                device_id,
                service_id,
                grant: Box::new(grant),
                body,
                consumer_expires_at,
                response,
            })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.reply(receiver).await.ok_or(RelayError::Shutdown)
    }

    /// Surrender every device session this relay owns if `check`, evaluated
    /// inside the actor immediately before the sessions are collected, still
    /// names a cause (M7-C181, M7-C182, M7-C184): each closes with that
    /// cause's typed reason and its owner lease is released through the
    /// fenced cleanup path. Returns the cause and how many sessions were
    /// closed, or `None` if the condition no longer held.
    pub async fn surrender_ownership(
        &self,
        check: OwnershipSurrenderCheck,
    ) -> Result<Option<(crate::membership_runtime::OwnershipSurrenderCause, usize)>, RelayError>
    {
        let (response, receiver) = oneshot::channel();
        self.tx
            .send(Command::SurrenderOwnership { check, response })
            .await
            .map_err(|_| RelayError::Shutdown)?;
        self.reply(receiver).await.ok_or(RelayError::Shutdown)
    }
}

impl tunnel_cluster_runtime::ownership_surrender::OwnershipSurrenderTarget for RelayHandle {
    type Error = RelayError;

    fn surrender_ownership<'a>(
        &'a self,
        recheck: OwnershipSurrenderCheck,
    ) -> tunnel_cluster_runtime::ownership_surrender::OwnershipSurrenderFuture<'a, Self::Error>
    {
        Box::pin(RelayHandle::surrender_ownership(self, recheck))
    }

    fn is_shutdown_error(error: &Self::Error) -> bool {
        matches!(error, RelayError::Shutdown)
    }
}

impl RelayHandle {
    /// Let the exits go one by one for up to `window`, each when nothing is
    /// open on it. The relay takes no new exit from then on. What is left at
    /// the end is closed by [`Self::shutdown`].
    #[cfg(test)]
    pub(crate) async fn let_exits_go(&self, window: Duration) -> Option<ExitsLetGo> {
        self.drain.start();
        self.let_exits_go_since(tokio::time::Instant::now(), window)
            .await
    }

    pub(super) async fn let_exits_go_since(
        &self,
        began: tokio::time::Instant,
        window: Duration,
    ) -> Option<ExitsLetGo> {
        // Queueing the command, pacing the exits and awaiting the last
        // response all consume the same leave window.
        let deadline = began.checked_add(window)?;
        let (done, gone) = oneshot::channel();
        let command = Command::LetExitsGo {
            began,
            window,
            done,
        };
        let all_gone = async {
            self.tx.send(command).await.ok()?;
            let went = self.reply(gone).await?;
            // No further OPEN can reach an exit. A response already
            // forgotten on the device can still have DATA or FIN queued
            // for its ingress. Keep the peer listener alive for just the
            // remainder of this same departure window.
            if let Some(responses) = self.http_hop_aggregates.responses() {
                responses.close();
                tokio::select! {
                    () = self.cancel.cancelled() => return None,
                    () = self.actor_completion.wait() => return None,
                    () = responses.wait() => {}
                }
            }
            // A different relay may own the session whose device socket
            // we carry. Let it finish its active streams and send LET_GO
            // before our peer transport shuts down. This shares the same
            // absolute deadline, including when that owner is not leaving.
            tokio::select! {
                () = self.cancel.cancelled() => return None,
                () = self.actor_completion.wait() => return None,
                () = self.drain.forwarded_devices_gone() => {}
            }
            // A late poll can see both the timer and the last receipt
            // ready. The timeout polls its inner future first.
            (tokio::time::Instant::now() < deadline).then_some(went)
        };
        tokio::time::timeout_at(deadline, all_gone).await.ok()?
    }

    /// How many exits are left, and how many of `most` went.
    pub async fn let_some_go(
        &self,
        most: usize,
        keep: usize,
        check: crate::even_out::ReleaseCheck,
    ) -> Option<(usize, usize)> {
        self.release_idle(most, keep, None, check).await
    }

    pub(super) async fn release_idle(
        &self,
        most: usize,
        keep: usize,
        only: Option<Box<OwnerToken>>,
        check: crate::even_out::ReleaseCheck,
    ) -> Option<(usize, usize)> {
        let (response, went) = oneshot::channel();
        let command = Command::LetSomeGo {
            only,
            most,
            keep,
            check,
            response,
        };
        self.tx.send(command).await.ok()?;
        self.reply(went).await
    }

    pub async fn shutdown(&self) -> Result<(), RelayError> {
        // A supervisor that has already terminated cannot consume a newly
        // queued Shutdown command.  Observe its recorded outcome first so a
        // panic or externally-aborted task is reported instead of awaiting a
        // response that can never arrive.
        if self.actor_completion.is_done() {
            self.maintenance_completion.wait().await;
            self.join_actor_task().await;
            self.join_maintenance_task().await;
            return self.shutdown_result(false);
        }
        let (response, receiver) = oneshot::channel();
        if self.tx.send(Command::Shutdown(response)).await.is_err() {
            self.actor_completion.wait().await;
            self.maintenance_completion.wait().await;
            self.join_actor_task().await;
            self.join_maintenance_task().await;
            return self.shutdown_result(false);
        }
        if self.reply(receiver).await.is_none() {
            self.actor_completion.wait().await;
            self.maintenance_completion.wait().await;
            self.join_actor_task().await;
            self.join_maintenance_task().await;
            return self.shutdown_result(false);
        }
        self.actor_completion.wait().await;
        self.maintenance_completion.wait().await;
        self.join_actor_task().await;
        self.join_maintenance_task().await;
        self.shutdown_result(true)
    }

    /// Whether the actor's shutdown closed every session and ran every owner
    /// release inside its deadline (task row E1-33).
    pub(crate) fn owner_release_complete(&self) -> bool {
        self.owner_release_complete.load(Ordering::Acquire)
    }

    pub(super) fn shutdown_result(&self, clean_command: bool) -> Result<(), RelayError> {
        if self.actor_completion.failed() {
            Err(RelayError::Transport("relay actor task failed".to_owned()))
        } else if self.maintenance_completion.failed() {
            Err(RelayError::Transport(
                "relay maintenance task failed".to_owned(),
            ))
        } else if self.background_failure.load(Ordering::Acquire) {
            Err(RelayError::Transport(
                "relay background task shutdown failed".to_owned(),
            ))
        } else if clean_command {
            Ok(())
        } else {
            Err(RelayError::Shutdown)
        }
    }

    pub(super) async fn abort_actor_task(&self) {
        self.cancel.cancel();
        if let Some(task) = &self.actor_task {
            task.abort_and_join().await;
            self.actor_completion.mark_aborted();
        }
    }

    pub(super) async fn abort_maintenance_task(&self) {
        self.cancel.cancel();
        if let Some(task) = &self.maintenance_task {
            task.abort_and_join().await;
            self.maintenance_completion.mark_stopped();
        }
    }

    pub(super) async fn join_actor_task(&self) {
        if let Some(task) = &self.actor_task {
            task.join().await;
        }
    }

    pub(super) async fn join_maintenance_task(&self) {
        if let Some(task) = &self.maintenance_task {
            task.join().await;
        }
    }
}

/// Admission scope hint; the resolved catalog identity remains authoritative.
pub(super) struct RegistrationTarget {
    pub(super) device_id: Uuid,
    pub(super) tenant_id: Option<Uuid>,
    pub(super) spki: String,
}

/// M3-16: how often a watched consumer's grant is re-read.
pub(super) const PRINCIPAL_WATCH_INTERVAL: Duration = Duration::from_secs(1);
/// M3-16: watched consumers per device session.  A consumer that cannot be
/// watched keeps working; its sessions fall back to the export's idle expiry.
pub(super) const MAX_PRINCIPAL_WATCHES_PER_SESSION: usize = 64;
/// M3-16 (review of #173): catalog re-reads of watched grants in flight at
/// once on this relay.  A due watch past the cap waits for a later tick, so
/// a relay with many watched consumers issues at most this many concurrent
/// grant reads, not one per consumer per second.
pub(super) const MAX_PRINCIPAL_WATCH_READS: usize = 32;
/// M3-16: up to this much random delay is added to each watch's next read,
/// so watches admitted together do not stay aligned into bursts.
pub(super) const PRINCIPAL_WATCH_JITTER_MS: u64 = 500;

/// The next time a watch should be re-read: the interval plus jitter.
pub(super) fn next_principal_watch_check() -> Instant {
    let jitter = (Uuid::new_v4().as_u128() % u128::from(PRINCIPAL_WATCH_JITTER_MS)) as u64;
    Instant::now() + PRINCIPAL_WATCH_INTERVAL + Duration::from_millis(jitter)
}

/// M3-16: the reason `PRINCIPAL_SESSIONS_END` carries.
pub(crate) const PRINCIPAL_SESSIONS_END_REASON: &str = "AUTHORIZATION_REVOKED";

/// One watched consumer (M3-16).
pub(super) struct PrincipalWatch {
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) tenant_id: Uuid,
    pub(super) next_check: Instant,
    pub(super) in_flight: bool,
}
