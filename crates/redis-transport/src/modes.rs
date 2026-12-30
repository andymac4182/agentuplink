//! Stateful Redis connection modes on a separately verified, exclusive line.

use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{
    connect::{Dial, Factory, Verified, Verify},
    error::{Error, Kind, Sent, Stage},
    line::Line,
    mode_contract::{
        AskingEvent, AskingPhase, ClientMode, ClientSetting, advance_asking,
        asking_target_is_single, client_command,
    },
    reply::Value,
    request::{Place, Reply, Request},
    script_debug::state::State as ScriptDebugState,
};

/// A checked Redis connection that has one owner and is never shared or
/// returned to the generic lease pool.
///
/// Generic [`Request`] use still refuses connection-scoped commands. This
/// handle is the only public route to the typed modes implemented here.
pub struct Exclusive<S, I> {
    pub(crate) line: Option<Line<S>>,
    identity: I,
    generation: u64,
    pub(crate) script_debug: ScriptDebugState,
}

impl<V, D> Factory<V, D>
where
    V: Verify,
    D: Dial,
{
    /// Opens, logs in and verifies a new connection for exclusive use.
    pub async fn connect_exclusive(
        &self,
        deadline: Instant,
    ) -> Result<Exclusive<D::Stream, V::Identity>, Error> {
        self.connect(deadline)
            .await
            .map(|verified| verified.exclusive())
    }
}

impl<S, I> Verified<S, I> {
    /// Keeps this checked connection dedicated to one caller.
    #[must_use]
    pub fn exclusive(self) -> Exclusive<S, I> {
        let generation = self.generation();
        Exclusive {
            line: Some(self.line),
            identity: self.identity,
            generation,
            script_debug: ScriptDebugState::Disabled,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, I> Exclusive<S, I> {
    /// The identity returned by the factory's verification step.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// The connection's sequence number at its factory.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Runs ordinary commands on this dedicated connection.
    ///
    /// A canceled or uncertain operation retires the socket. It is never
    /// replayed and this handle cannot return it to a pool.
    pub async fn run(&mut self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        if !matches!(self.script_debug, ScriptDebugState::Disabled) {
            return Err(Error::unsent(
                Kind::Refused("SCRIPT DEBUG requires its caller-owned session API"),
                Stage::Check,
            ));
        }
        if request.place() > Place::Leased {
            return Err(Error::unsent(
                Kind::Refused("the command is not valid on an exclusive connection"),
                Stage::Check,
            ));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let Some(mut line) = self.line.take() else {
            return Err(Error::unsent(Kind::Closed, Stage::Check));
        };
        let result = line
            .run(request, Place::Leased, deadline, Stage::Reply)
            .await;
        if result.is_ok()
            || result
                .as_ref()
                .is_err_and(|error| error.sent() == Sent::Answered)
        {
            self.line = Some(line);
        }
        result
    }

    /// Sends ASKING, waits for its exact `+OK`, then sends one validated
    /// request on the same line. Both exchanges share `deadline`.
    ///
    /// The request must contain exactly one command. An ASKING acknowledgement
    /// alone is never allowed to consume a later caller's command. No retry is
    /// attempted if either write or reply becomes uncertain.
    pub async fn asking(&mut self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        if !matches!(self.script_debug, ScriptDebugState::Disabled) {
            return Err(Error::unsent(
                Kind::Refused("SCRIPT DEBUG must be disabled before another connection mode"),
                Stage::Check,
            ));
        }
        let commands = request.command_count();
        if !asking_target_is_single(commands)
            || !matches!(request.place(), Place::Shared | Place::Leased)
        {
            return Err(Error::unsent(
                Kind::Refused("ASKING requires one ordinary command"),
                Stage::Check,
            ));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let Some(mut line) = self.line.take() else {
            return Err(Error::unsent(Kind::Closed, Stage::Check));
        };

        let Some(mut phase) = advance_asking(AskingPhase::Ready, AskingEvent::SentAsking) else {
            return Err(Error::unsent(Kind::Closed, Stage::Check));
        };
        let asking = line
            .run(
                Request::new("ASKING"),
                Place::Refused,
                deadline,
                Stage::Reply,
            )
            .await;
        let acknowledgement = match asking {
            Ok(reply) => reply,
            Err(error) => {
                let _ = advance_asking(phase, AskingEvent::Abort);
                if error.sent() == Sent::Answered {
                    // Redis answered the control command. Its error is kept,
                    // while the caller's actual command is still definitely
                    // unsent.
                    self.line = Some(line);
                }
                return Err(Error::new(error.kind().clone(), Stage::Reply, Sent::No)
                    .with_completed(error.completed()));
            }
        };
        if !matches!(acknowledgement.value(), Value::Status(b"OK")) {
            drop(acknowledgement);
            let _ = advance_asking(phase, AskingEvent::Abort);
            return Err(Error::new(
                Kind::Refused("ASKING did not return OK"),
                Stage::Reply,
                Sent::No,
            ));
        }
        drop(acknowledgement);
        let Some(next) = advance_asking(phase, AskingEvent::AskingAccepted) else {
            return Err(Error::new(
                Kind::Refused("ASKING state is invalid"),
                Stage::Reply,
                Sent::No,
            ));
        };
        phase = next;
        phase = match advance_asking(phase, AskingEvent::StartTarget { commands }) {
            Some(phase) => phase,
            None => {
                let _ = advance_asking(phase, AskingEvent::Abort);
                return Err(Error::unsent(
                    Kind::Refused("ASKING requires one ordinary command"),
                    Stage::Check,
                ));
            }
        };

        let result = line
            .run(request, Place::Leased, deadline, Stage::Reply)
            .await;
        if result.is_ok()
            || result
                .as_ref()
                .is_err_and(|error| error.sent() == Sent::Answered)
        {
            let _ = advance_asking(phase, AskingEvent::TargetAnswered);
            self.line = Some(line);
        } else {
            let _ = advance_asking(phase, AskingEvent::Abort);
        }
        result
    }

    /// Enables replica reads on this connection and returns Redis's reply.
    pub async fn read_only(&mut self, deadline: Instant) -> Result<Reply, Error> {
        self.set_mode(Request::new("READONLY"), deadline).await
    }

    /// Restores primary-only behavior on this connection and returns Redis's
    /// reply.
    pub async fn read_write(&mut self, deadline: Instant) -> Result<Reply, Error> {
        self.set_mode(Request::new("READWRITE"), deadline).await
    }

    /// Sets client eviction protection for this connection and returns Redis's
    /// complete reply. Redis 7.0 and later return `+OK` on success. A complete
    /// Redis error remains answered and leaves this socket available; a lost
    /// or cancelled exchange retires it without replay or redial.
    ///
    /// This protects the current client connection from Redis client eviction.
    /// Data-key maxmemory eviction remains governed by the server policy.
    /// An unexpected acknowledgement retires the connection.
    pub async fn client_no_evict(
        &mut self,
        mode: ClientMode,
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.set_client_setting(ClientSetting::NoEvict(mode), deadline)
            .await
    }

    /// Controls whether commands on this connection update key LRU/LFU
    /// statistics and returns Redis's complete reply. Redis 7.2 and later
    /// return `+OK` on success. An explicit `TOUCH` still updates key access
    /// statistics while this mode is on.
    ///
    /// A complete Redis error leaves the socket available. A lost or cancelled
    /// exchange or unexpected acknowledgement retires it without replay.
    pub async fn client_no_touch(
        &mut self,
        mode: ClientMode,
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.set_client_setting(ClientSetting::NoTouch(mode), deadline)
            .await
    }

    /// Advertises support for Valkey redirects on this dedicated connection.
    ///
    /// A later REDIRECT is an answered server error. The caller decides how to
    /// handle it. This client never follows the redirect or replays the command.
    /// Drop the connection to discard its capabilities.
    pub async fn client_capa_redirect(&mut self, deadline: Instant) -> Result<Reply, Error> {
        self.set_client_setting(ClientSetting::CapaRedirect, deadline)
            .await
    }

    /// Marks this connection as a Valkey import source or clears that flag.
    ///
    /// Enabling requires a server already configured for import. This method
    /// never changes server configuration. Only an exact `+OK` confirms the
    /// setting. An answered server error leaves the connection usable, while
    /// cancellation, a lost reply or an unexpected acknowledgement retires it.
    pub async fn client_import_source(
        &mut self,
        mode: ClientMode,
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.set_client_setting(ClientSetting::ImportSource(mode), deadline)
            .await
    }

    async fn set_client_setting(
        &mut self,
        setting: ClientSetting,
        deadline: Instant,
    ) -> Result<Reply, Error> {
        let [subcommand, state] = client_command(setting);
        let request = Request::new("CLIENT").arg(subcommand).arg(state);
        self.set_mode(request, deadline).await
    }

    async fn set_mode(&mut self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        if !matches!(self.script_debug, ScriptDebugState::Disabled) {
            return Err(Error::unsent(
                Kind::Refused("SCRIPT DEBUG must be disabled before another connection mode"),
                Stage::Check,
            ));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let Some(mut line) = self.line.take() else {
            return Err(Error::unsent(Kind::Closed, Stage::Check));
        };
        let result = line
            .run(request, Place::Refused, deadline, Stage::Reply)
            .await;
        match result {
            Ok(reply) if matches!(reply.value(), Value::Status(b"OK")) => {
                self.line = Some(line);
                Ok(reply)
            }
            Ok(reply) => Ok(reply),
            Err(error) if error.sent() == Sent::Answered => {
                self.line = Some(line);
                Err(error)
            }
            Err(error) => Err(error),
        }
    }
}

impl<S, I> std::fmt::Debug for Exclusive<S, I> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Exclusive")
            .field("connected", &self.line.is_some())
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}
