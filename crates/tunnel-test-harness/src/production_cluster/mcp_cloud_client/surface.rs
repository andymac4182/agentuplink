//! M3-13 resources, prompts, and profile-specific resource subscriptions
//! through the registered cloud-client production-cluster gate.

use std::collections::BTreeSet;

#[allow(deprecated)]
use rmcp::model::SubscribeRequestParams;
use rmcp::model::{
    CallToolRequestParams, GetPromptRequestParams, ReadResourceRequestParams, ResourceContents,
    Role, ServerNotification, SubscriptionFilter,
};
use rmcp::service::SubscriptionEnd;
use tokio::time::timeout;

use super::wire::GateClient;
use super::{Client, Combo, Gate, WAIT, WireCounts, arguments, record_argument_sentinel, text_of};
use crate::{HarnessError, Result};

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

impl McpSurfaceEvidence {
    pub(super) fn checks(&self, name: &str, current: bool) -> [(String, bool); 4] {
        let wire = &self.wire;
        let lifecycle = if current {
            "server/discover"
        } else {
            "initialize"
        };
        let subscription = if current {
            "subscriptions/listen"
        } else {
            "resources/subscribe"
        };
        let success = |method: &str, count| {
            wire.post(method) == count && wire.result(method) == count && wire.error(method) == 0
        };
        // note_post runs once outside the HTTP retry loop. Refusals and
        // resends are checked across cases independently of these counts.
        let expected_posts = if current { 7 } else { 9 };
        let exact_posts = wire
            .posts
            .values()
            .try_fold(0_u64, |sum, n| sum.checked_add(*n));
        [
            (
                format!("{name} surface: resource list, text and blob"),
                self.resources_list_exact
                    && self.text_resource_exact
                    && self.blob_resource_exact
                    && success("resources/list", 1)
                    && success("resources/read", 2),
            ),
            (
                format!("{name} surface: prompt list and message"),
                self.prompts_list_exact
                    && self.prompt_get_exact
                    && success("prompts/list", 1)
                    && success("prompts/get", 1),
            ),
            (
                format!("{name} surface: {subscription} and exact resource update"),
                self.subscription_method == subscription
                    && self.subscription_accepted
                    && self.resource_update_received
                    && success(subscription, 1)
                    && self.touch_result_exact == (!current).then_some(true)
                    && self.subscription_ended_cleanly == current.then_some(true)
                    && success("tools/call:touch", u64::from(!current)),
            ),
            (
                format!("{name} surface: {lifecycle} and exact logical request counts"),
                success(lifecycle, 1)
                    && wire.post("notifications/initialized") == u64::from(!current)
                    && exact_posts == Some(expected_posts),
            ),
        ]
    }
}

/// Use the same client lifecycle, retry limit and joined drains as the other cases.
pub(super) async fn exercise(gate: &Gate<'_>, combo: &Combo) -> Result<McpSurfaceEvidence> {
    let (client, handler, ledger) = gate.connect(combo).await?;
    let mut evidence = McpSurfaceEvidence::default();
    let outcome = async {
        resources(&client, &mut evidence).await?;
        prompts(&client, &mut evidence).await?;
        if combo.current() {
            listen(&client, &mut evidence).await
        } else {
            subscribe(&client, &handler, &mut evidence).await
        }
    }
    .await;
    Gate::close(client, &ledger).await;
    outcome?;
    if !combo.current() {
        evidence.resource_update_received = handler.exact_resource_update();
    }
    evidence.wire = ledger.counts();
    Ok(evidence)
}

async fn resources(client: &Client, evidence: &mut McpSurfaceEvidence) -> Result<()> {
    let resources = request("resources/list", client.list_all_resources()).await?;
    let actual_uris = resources
        .iter()
        .map(|resource| resource.uri.as_str())
        .collect::<BTreeSet<_>>();
    let expected_uris = [
        tunnel_mcp_fixture::RESOURCE_TEXT_URI,
        tunnel_mcp_fixture::RESOURCE_BLOB_URI,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    evidence.resources_list_exact =
        resources.len() == expected_uris.len() && actual_uris == expected_uris;

    let text = request(
        "resources/read text",
        client.read_resource(ReadResourceRequestParams::new(
            tunnel_mcp_fixture::RESOURCE_TEXT_URI,
        )),
    )
    .await?;
    evidence.text_resource_exact = matches!(text.contents.as_slice(), [
        ResourceContents::TextResourceContents { uri, mime_type, text, .. }]
            if uri == tunnel_mcp_fixture::RESOURCE_TEXT_URI
                && mime_type.as_deref() == Some("text/plain")
                && text == tunnel_mcp_fixture::RESOURCE_TEXT
    );

    let blob = request(
        "resources/read blob",
        client.read_resource(ReadResourceRequestParams::new(
            tunnel_mcp_fixture::RESOURCE_BLOB_URI,
        )),
    )
    .await?;
    evidence.blob_resource_exact = matches!(blob.contents.as_slice(), [
        ResourceContents::BlobResourceContents { uri, mime_type, blob, .. }]
            if uri == tunnel_mcp_fixture::RESOURCE_BLOB_URI
                && mime_type.as_deref() == Some("image/png")
                && blob == tunnel_mcp_fixture::IMAGE_PNG_BASE64
    );

    Ok(())
}

async fn prompts(client: &Client, evidence: &mut McpSurfaceEvidence) -> Result<()> {
    let prompts = request("prompts/list", client.list_all_prompts()).await?;
    evidence.prompts_list_exact = prompts.len() == 1
        && prompts[0].name == tunnel_mcp_fixture::PROMPT_NAME
        && prompts[0].arguments.as_ref().is_some_and(|arguments| {
            arguments.len() == 1
                && arguments[0].name == "name"
                && arguments[0].required == Some(true)
        });

    let prompt_arguments = arguments(serde_json::json!({"name": "Ada"}));
    let prompt = request(
        "prompts/get",
        client.get_prompt(
            GetPromptRequestParams::new(tunnel_mcp_fixture::PROMPT_NAME)
                .with_arguments(prompt_arguments),
        ),
    )
    .await?;
    let expected_prompt = tunnel_mcp_fixture::prompt_text("Ada");
    evidence.prompt_get_exact = matches!(prompt.messages.as_slice(), [message]
        if message.role == Role::User
            && message.content.as_text().is_some_and(|text| text.text == expected_prompt));
    Ok(())
}

async fn listen(client: &Client, evidence: &mut McpSurfaceEvidence) -> Result<()> {
    let uri = tunnel_mcp_fixture::RESOURCE_TEXT_URI;
    evidence.subscription_method = "subscriptions/listen".to_owned();
    let requested = SubscriptionFilter::builder()
        .resource_subscription(uri)
        .build();
    let mut subscription =
        request("subscriptions/listen", client.listen(requested.clone())).await?;
    evidence.subscription_accepted = subscription.acknowledged() == &requested;
    let update = request("subscriptions/listen update", subscription.next()).await?;
    evidence.resource_update_received = matches!(
        update,
        Some(ServerNotification::ResourceUpdatedNotification(ref updated))
            if updated.params.uri == uri
    );
    let ended = request("subscriptions/listen end", subscription.next()).await?;
    evidence.subscription_ended_cleanly =
        Some(ended.is_none() && matches!(subscription.end(), Some(SubscriptionEnd::Graceful(_))));
    Ok(())
}

#[allow(deprecated)]
async fn subscribe(
    client: &Client,
    handler: &GateClient,
    evidence: &mut McpSurfaceEvidence,
) -> Result<()> {
    let uri = tunnel_mcp_fixture::RESOURCE_TEXT_URI;
    evidence.subscription_method = "resources/subscribe".to_owned();
    request(
        "resources/subscribe",
        client.subscribe(SubscribeRequestParams::new(uri)),
    )
    .await?;
    evidence.subscription_accepted = handler.resource_updates() == 0;
    let params = serde_json::json!({"uri": uri});
    record_argument_sentinel(&params)?;
    let touched = request(
        "tools/call touch",
        client.call_tool(CallToolRequestParams::new("touch").with_arguments(arguments(params))),
    )
    .await?;
    evidence.touch_result_exact = Some(
        touched.is_error != Some(true)
            && touched.content.len() == 1
            && text_of(&touched).as_deref() == Some("touched subscribed=true"),
    );
    if !handler
        .wait_for(WAIT, |state| state.resource_updates() > 0)
        .await
    {
        return Err(HarnessError::Timeout(
            "MCP surface resource update notification timed out".into(),
        ));
    }
    Ok(())
}

async fn request<T, E>(
    step: &'static str,
    future: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    timeout(WAIT, future)
        .await
        .map_err(|_| HarnessError::Timeout(format!("MCP surface {step} timed out")))?
        .map_err(|_| HarnessError::Process(format!("MCP surface {step} failed")))
}
