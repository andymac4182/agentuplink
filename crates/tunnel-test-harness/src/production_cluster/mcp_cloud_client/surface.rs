//! M3-13 resources, prompts, and profile-specific resource subscriptions
//! through the registered cloud-client production-cluster gate.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, ClientConfig, GetPromptRequestParams, ProtocolVersion,
    ReadResourceRequestParams, ResourceContents, ResourceUpdatedNotificationParam,
    ServerNotification, SubscriptionFilter,
};
#[allow(deprecated)]
use rmcp::model::SubscribeRequestParams;
use rmcp::service::{NotificationContext, RunningService, SubscriptionEnd};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, UnixSocketHttpClient};
use rmcp::{ClientHandler, ClientLifecycleMode, ClientServiceExt, RoleClient};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::wire::{BoundedRetry, CountingHttpClient, WireLedger};
use super::{Combo, Gate, PROFILE_2025, PROFILE_2026, WireCounts};
use crate::{HarnessError, Result};

const REQUEST_BOUND: Duration = Duration::from_secs(30);
const UPDATE_QUEUE: usize = 4;

/// Exact outcomes for the resource and prompt surface, plus the subscription
/// route selected by the negotiated profile.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct McpSurfaceEvidence {
    pub resources_list_exact: bool,
    pub text_resource_exact: bool,
    pub blob_resource_exact: bool,
    pub prompts_list_exact: bool,
    pub prompt_get_exact: bool,
    pub subscription_method: String,
    pub subscription_accepted: bool,
    pub resource_update_received: bool,
    /// Present only for 2025-11-25, whose update follows a `touch` call.
    pub touch_result_exact: Option<bool>,
    /// Present only for 2026-07-28, whose request-scoped listener ends after
    /// its accepted update.
    pub subscription_ended_cleanly: Option<bool>,
    pub wire: WireCounts,
}

#[derive(Clone)]
struct SurfaceHandler {
    protocol: Option<ProtocolVersion>,
    updates: mpsc::Sender<String>,
}

impl ClientHandler for SurfaceHandler {
    fn get_info(&self) -> ClientConfig {
        self.protocol.as_ref().map_or_else(ClientConfig::default, |protocol| {
            ClientConfig::default().with_protocol_version(protocol.clone())
        })
    }

    async fn on_resource_updated(
        &self,
        params: ResourceUpdatedNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let _ = self.updates.try_send(params.uri);
    }
}

type SurfaceClient = RunningService<RoleClient, SurfaceHandler>;

/// Drive all resource and prompt methods and the subscription mechanism for
/// the profile through the existing relay-c, peer, and device path.
#[allow(deprecated)]
#[allow(clippy::too_many_lines)]
pub(super) async fn exercise(gate: &Gate<'_>, combo: &Combo) -> Result<McpSurfaceEvidence> {
    if combo.service.profile != PROFILE_2025 && combo.service.profile != PROFILE_2026 {
        return Err(HarnessError::InvalidInput(
            "MCP surface profile is not pinned".into(),
        ));
    }
    let (client, mut updates, ledger) = connect(gate, combo).await?;
    let mut evidence = McpSurfaceEvidence::default();
    let outcome = async {
        let resources = request("resources/list", client.list_all_resources()).await?;
        let actual_uris = resources
            .iter()
            .map(|resource| resource.uri.clone())
            .collect::<BTreeSet<_>>();
        let expected_uris = [
            tunnel_mcp_fixture::RESOURCE_TEXT_URI,
            tunnel_mcp_fixture::RESOURCE_BLOB_URI,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
        evidence.resources_list_exact = resources.len() == expected_uris.len()
            && actual_uris == expected_uris;

        let text = request(
            "resources/read text",
            client.read_resource(ReadResourceRequestParams::new(
                tunnel_mcp_fixture::RESOURCE_TEXT_URI,
            )),
        )
        .await?;
        evidence.text_resource_exact = matches!(text.contents.as_slice(), [
            ResourceContents::TextResourceContents { uri, mime_type, text, .. }
                if uri == tunnel_mcp_fixture::RESOURCE_TEXT_URI
                    && mime_type.as_deref() == Some("text/plain")
                    && text == tunnel_mcp_fixture::RESOURCE_TEXT
        ]);

        let blob = request(
            "resources/read blob",
            client.read_resource(ReadResourceRequestParams::new(
                tunnel_mcp_fixture::RESOURCE_BLOB_URI,
            )),
        )
        .await?;
        evidence.blob_resource_exact = matches!(blob.contents.as_slice(), [
            ResourceContents::BlobResourceContents { uri, mime_type, blob, .. }
                if uri == tunnel_mcp_fixture::RESOURCE_BLOB_URI
                    && mime_type.as_deref() == Some("image/png")
                    && blob == tunnel_mcp_fixture::IMAGE_PNG_BASE64
        ]);

        let prompts = request("prompts/list", client.list_all_prompts()).await?;
        evidence.prompts_list_exact = prompts.len() == 1
            && prompts[0].name == tunnel_mcp_fixture::PROMPT_NAME
            && prompts[0].arguments.as_ref().is_some_and(|arguments| {
                arguments.len() == 1
                    && arguments[0].name == "name"
                    && arguments[0].required == Some(true)
            });

        let mut prompt_arguments = serde_json::Map::new();
        prompt_arguments.insert("name".to_owned(), serde_json::Value::String("Ada".to_owned()));
        let prompt = request(
            "prompts/get",
            client.get_prompt(
                GetPromptRequestParams::new(tunnel_mcp_fixture::PROMPT_NAME)
                    .with_arguments(prompt_arguments),
            ),
        )
        .await?;
        let expected_prompt = tunnel_mcp_fixture::prompt_text("Ada");
        let prompt_texts = prompt
            .messages
            .iter()
            .filter_map(|message| message.content.as_text().map(|text| text.text.as_str()))
            .collect::<Vec<_>>();
        evidence.prompt_get_exact = prompt.messages.len() == 1
            && prompt_texts == [expected_prompt.as_str()];

        let uri = tunnel_mcp_fixture::RESOURCE_TEXT_URI;
        if combo.service.profile == PROFILE_2026 {
            evidence.subscription_method = "subscriptions/listen".to_owned();
            let requested = SubscriptionFilter::builder()
                .resource_subscription(uri)
                .build();
            let mut subscription = request(
                "subscriptions/listen",
                client.listen(requested.clone()),
            )
            .await?;
            evidence.subscription_accepted = subscription.acknowledged() == &requested;
            let update = request("subscriptions/listen update", subscription.next()).await?;
            evidence.resource_update_received = matches!(
                update,
                Some(ServerNotification::ResourceUpdatedNotification(ref updated))
                    if updated.params.uri == uri
            );
            let ended = request("subscriptions/listen end", subscription.next()).await?;
            evidence.subscription_ended_cleanly = Some(
                ended.is_none()
                    && matches!(subscription.end(), Some(SubscriptionEnd::Graceful(_))),
            );
        } else {
            evidence.subscription_method = "resources/subscribe".to_owned();
            request(
                "resources/subscribe",
                client.subscribe(SubscribeRequestParams::new(uri)),
            )
            .await?;
            evidence.subscription_accepted = true;

            let mut arguments = serde_json::Map::new();
            arguments.insert("uri".to_owned(), serde_json::Value::String(uri.to_owned()));
            let touched = request(
                "tools/call touch",
                client.call_tool(
                    CallToolRequestParams::new("touch").with_arguments(arguments),
                ),
            )
            .await?;
            let touch_exact = call_text(&touched).as_deref() == Some("touched subscribed=true");
            evidence.touch_result_exact = Some(touch_exact);
            if !touch_exact {
                return Err(HarnessError::Process(
                    "MCP surface touch did not report an active synthetic subscription".into(),
                ));
            }
            let update = timeout(REQUEST_BOUND, updates.recv())
                .await
                .map_err(|_| {
                    HarnessError::Timeout(
                        "MCP surface resource update notification timed out".into(),
                    )
                })?;
            evidence.resource_update_received = update.as_deref() == Some(uri);
        }
        Ok::<_, HarnessError>(())
    }
    .await;

    close(client, &ledger).await;
    outcome?;
    evidence.wire = ledger.counts();
    Ok(evidence)
}

async fn connect(
    gate: &Gate<'_>,
    combo: &Combo,
) -> Result<(SurfaceClient, mpsc::Receiver<String>, Arc<WireLedger>)> {
    let uri = gate.uri(combo);
    let socket = gate
        .sidecar
        .socket
        .to_str()
        .ok_or_else(|| HarnessError::InvalidInput("MCP sidecar socket path is invalid".into()))?;
    let ledger = Arc::new(WireLedger::default());
    let http = CountingHttpClient::new(
        UnixSocketHttpClient::new(socket, &uri),
        Arc::clone(&ledger),
        Arc::clone(&gate.freeze),
    );
    let mut config =
        StreamableHttpClientTransportConfig::with_uri(uri).auth_header(gate.token.clone());
    config.retry_config = Arc::new(BoundedRetry);
    let transport = StreamableHttpClientTransport::with_client(http, config);
    let (updates, receiver) = mpsc::channel(UPDATE_QUEUE);
    let (handler, lifecycle) = if combo.service.profile == PROFILE_2026 {
        (
            SurfaceHandler {
                protocol: None,
                updates,
            },
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
    } else {
        (
            SurfaceHandler {
                protocol: Some(ProtocolVersion::V_2025_11_25),
                updates,
            },
            ClientLifecycleMode::Initialize,
        )
    };
    let client = timeout(
        REQUEST_BOUND,
        handler.clone().serve_with_lifecycle(transport, lifecycle),
    )
    .await
    .map_err(|_| HarnessError::Timeout("MCP surface lifecycle timed out".into()))?
    .map_err(|_| HarnessError::Process("MCP surface lifecycle failed".into()))?;
    Ok((client, receiver, ledger))
}

async fn request<T, E>(
    step: &'static str,
    future: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    timeout(REQUEST_BOUND, future)
        .await
        .map_err(|_| HarnessError::Timeout(format!("MCP surface {step} timed out")))?
        .map_err(|_| HarnessError::Process(format!("MCP surface {step} failed")))
}

fn call_text(result: &rmcp::model::CallToolResult) -> Option<String> {
    result
        .content
        .iter()
        .find_map(|content| content.as_text().map(|text| text.text.clone()))
}

async fn close(client: SurfaceClient, ledger: &WireLedger) {
    let _ = timeout(REQUEST_BOUND, client.cancel()).await;
    ledger.finish_drains(REQUEST_BOUND).await;
}
