//! Evidence for device attempts during the restart tests. A lost reply can
//! hide a claim even when the owner lease has already been released.
use super::*;
use redis::aio::MultiplexedConnection;
use restart_checks::{DeviceAttempt, DeviceEvidence, RefusalWatch, check_epoch};

async fn attempt(config: ConnectConfig) -> GateResult<DeviceAttempt<ConnectionHandle>> {
    let result = timeout(PROCESS_BOUND, connect(ConnectOptions::new(config)))
        .await
        .map_err(|_| "device connection deadline")?;
    DeviceAttempt::classify(result)
}

/// Only for positive waits. Pending attempts prove nothing about refusal.
pub(super) async fn ready_session(config: ConnectConfig) -> GateResult<Option<ConnectionHandle>> {
    let DeviceAttempt::Accepted(mut session) = attempt(config).await? else {
        return Ok(None);
    };
    if !matches!(timeout(PROCESS_BOUND, session.wait_ready()).await,
        Ok(Ok(info)) if info.generation > 0)
    {
        let cleanup = stop_second(&session).await;
        eprintln!("restart device: accepted=true ready=false cleanup={cleanup:?}");
        cleanup?;
        return Err("accepted device lost readiness");
    }
    Ok(Some(session))
}

pub(super) async fn stop_second(session: &ConnectionHandle) -> GateResult {
    timeout(PROCESS_BOUND, session.stop())
        .await
        .map_err(|_| "second device stop deadline")?
        .map_err(|_| "stop second device")
}

pub(super) struct DeviceProbe {
    config: ConnectConfig,
    address: SocketAddr,
    tls: Arc<ClientConfig>,
    epoch_key: String,
    run: String,
    epoch: u64,
}

impl DeviceProbe {
    pub(super) async fn start(
        fixture: &Fixture,
        admin: &mut MultiplexedConnection,
        config: ConnectConfig,
    ) -> GateResult<Self> {
        let address = fixture.relays[1].device;
        require(
            config.relay_url == format!("wss://localhost:{}/v1/tunnel/control", address.port()),
            "device probe must target the second relay",
        )?;
        let credentials = &config.credentials;
        let tls = tunnel_transport::load_client_config_from_pem_with_alpn(
            &fs::read(&credentials.client_certificate).map_err(|_| "device probe certificate")?,
            &fs::read(&credentials.client_key).map_err(|_| "device probe key")?,
            &fs::read(&credentials.server_ca).map_err(|_| "device probe CA")?,
            &[b"http/1.1"],
        )
        .map_err(|_| "device probe TLS configuration")?;
        let namespace = fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?;
        let epoch_key = format!(
            "tunnel-catalog:{namespace}:coord:epoch:{}:{}",
            fixture.tenant_id, config.device_id
        );
        let (run, epoch) = owner_evidence(admin, &epoch_key).await?;
        require(epoch > 0, "missing prior device claim")?;
        Ok(Self {
            config,
            address,
            tls,
            epoch_key,
            run,
            epoch,
        })
    }

    pub(super) fn require_copy(&self, original_run: &str, original_epoch: u64) -> GateResult {
        require(
            self.run != original_run && self.epoch == original_epoch,
            "copy did not start with the original owner on a distinct run",
        )
    }

    async fn unchanged(&self, admin: &mut MultiplexedConnection) -> GateResult {
        let (run, epoch) = owner_evidence(admin, &self.epoch_key).await?;
        check_epoch(&self.run, self.epoch, &run, epoch)
    }

    pub(super) async fn finish(
        &self,
        admin: &mut MultiplexedConnection,
        phase: &'static str,
        watch: RefusalWatch,
    ) -> GateResult {
        self.unchanged(admin).await?;
        eprintln!("restart watch: phase={phase} owner_epoch=unchanged evidence={watch:?}");
        watch.finish()
    }

    pub(super) async fn check(
        &self,
        admin: &mut MultiplexedConnection,
    ) -> GateResult<DeviceEvidence> {
        let deadline = tokio::time::Instant::now() + PROCESS_BOUND;
        let result = match attempt(self.config.clone()).await {
            Ok(attempt) => {
                attempt
                    .evidence(
                        async |session| stop_second(&session).await,
                        self.control_reply(deadline),
                    )
                    .await
            }
            Err(reason) => Err(reason),
        };
        // A direct OWNER_BUSY reply must meet the same deadline as the
        // authenticated fallback. Always check the epoch, even on failure.
        let result = result.and_then(|evidence| {
            require(
                tokio::time::Instant::now() < deadline,
                "late device evidence",
            )?;
            Ok(evidence)
        });
        let owner = self.unchanged(admin).await;
        if result.is_err() || owner.is_err() {
            eprintln!("restart device: evidence={result:?} unchanged_owner={owner:?}");
        }
        owner?;
        result
    }

    // The client sanitizes HTTP upgrade errors. Require a fresh, authenticated
    // control request to actually return the pre-upgrade cluster refusal. The
    // durable epoch separately covers the original attempt, including a claim
    // followed by a failed data upgrade and immediate release.
    async fn control_reply(&self, deadline: tokio::time::Instant) -> GateResult<CanaryReply> {
        tokio::time::timeout_at(deadline, async {
            let socket = tokio::net::TcpStream::connect(self.address)
                .await
                .map_err(|_| "control probe TCP")?;
            let stream = TlsConnector::from(self.tls.clone())
                .connect(
                    ServerName::try_from("localhost").map_err(|_| "control probe name")?,
                    socket,
                )
                .await
                .map_err(|_| "control probe TLS")?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| "control probe handshake")?;
            let request = Request::get("/v1/tunnel/control")
                .header("host", "localhost")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header(
                    "sec-websocket-key",
                    tokio_tungstenite::tungstenite::handshake::client::generate_key(),
                )
                .header("sec-websocket-version", "13")
                .header(
                    "sec-websocket-protocol",
                    tunnel_protocol::CONTROL_SUBPROTOCOL,
                )
                .body(http_body_util::Empty::<Bytes>::new())
                .map_err(|_| "control probe request")?;
            let check = async move {
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| "control probe response")?;
                drop(sender);
                let status = response.status().as_u16();
                require(status != 101, "control probe upgraded instead of refusing")?;
                let body = Limited::new(response.into_body(), 4096)
                    .collect()
                    .await
                    .map_err(|_| "control probe response body")?
                    .to_bytes();
                CanaryReply::parse_refusal(status, &body)
            };
            let (reply, joined) = tokio::join!(check, connection);
            let checked = finish_exchange(
                "device-control",
                Some(reply),
                joined.map_err(|_| "control probe cleanup"),
            )?;
            require(tokio::time::Instant::now() < deadline, "late control probe")?;
            Ok(checked)
        })
        .await
        .map_err(|_| "control probe deadline")?
    }
}

// The tenant/device counter advances atomically on a new session claim. It
// has no TTL and neither an expired lease nor cleanup can roll it back.
async fn owner_evidence(admin: &mut MultiplexedConnection, key: &str) -> GateResult<(String, u64)> {
    timeout(IO_BOUND, async {
        let run = redis_run(admin).await?;
        let epoch = redis::cmd("GET")
            .arg(key)
            .query_async(admin)
            .await
            .map_err(|_| "read durable device owner epoch")?;
        Ok((run, epoch))
    })
    .await
    .map_err(|_| "device owner evidence deadline")?
}
