#![forbid(unsafe_code)]
//! T3 Code's Connect contract over an Agent Uplink relay
//! (docs/t3-connect.md).
//!
//! This is an [`Adapter`] of `tunnel-public`, and translates.  A linked T3
//! environment is a public address of the relay, its host a device that
//! joined, its account a person of the tenant, and its held webhooks wait in
//! the relay's own queue.  What is kept here is only what T3 Code alone
//! knows: the environment's key and label, its preferences, its agents'
//! activity, and requests of hosts that wait for approval.

mod activity;
mod api;
mod app;
mod apps;
pub mod contract;
mod environment;
mod hooks;
mod host_requests;
mod link;
mod openapi;
pub mod records;
mod sealed_push;
mod settings;
mod tokens;

use std::{path::Path, sync::Arc};

use axum::Router;
use base64::{Engine, engine::general_purpose::STANDARD};
use http::HeaderMap;
use serde_json::{Map, Value, json};
use tunnel_catalog::PublicAddress;
use tunnel_public::{
    Adapter, Opened, Tenant, TenantSettings,
    adapter::{BoxFuture, HttpProxyOptions},
    identity::AccessError,
    signin::Client,
    store::{HeldRequest, Store, StoreError},
};

pub use sealed_push::{SealedPushMetrics, sealed_push_metrics};
pub use settings::{SealedPushSettings, T3Settings};

use records::Records;
use sealed_push::Gateway;

/// The adapter a tenant's file names as `t3-connect`.
pub struct T3Connect;

struct OpenT3Connect {
    settings: T3Settings,
    sealed_push: Option<Arc<Gateway>>,
}

fn read(table: &Map<String, Value>) -> Result<T3Settings, String> {
    if table.contains_key("clerk") {
        return Err("[adapter.clerk] is not supported any more: remove it, and sign people in with [passkeys] or a [provider]".into());
    }
    serde_json::from_value(Value::Object(table.clone()))
        .map_err(|error| format!("[adapter]: {error}"))
}

impl Adapter for T3Connect {
    fn kind(&self) -> &'static str {
        "t3-connect"
    }

    fn check(&self, _: &TenantSettings, table: &mut Map<String, Value>) -> Result<(), String> {
        let mut settings = read(table)?;
        settings.normalize()?;
        if let Ok(Value::Object(normal)) = serde_json::to_value(settings) {
            *table = normal;
        }
        Ok(())
    }

    fn open(
        &self,
        _tenant: &TenantSettings,
        table: &Map<String, Value>,
        secrets: &Path,
    ) -> Result<Arc<dyn Opened>, String> {
        let settings = read(table)?;
        let sealed_push = settings
            .sealed_push
            .as_ref()
            .map(|gateway| Gateway::new(gateway, secrets).map(Arc::new))
            .transpose()?;
        Ok(Arc::new(OpenT3Connect {
            settings,
            sealed_push,
        }))
    }

    fn forget<'a>(
        &'a self,
        store: &'a Store,
        account: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move { Records(store.clone()).forget_account(account).await })
    }

    fn guide(&self, _: &TenantSettings, _: &Map<String, Value>, origin: &str) -> String {
        let host = origin.trim_start_matches("https://");
        let key = STANDARD.encode(format!("{host}$"));
        let cli = apps::CLI_CLIENT_ID;
        format!(
            "Set these on each T3 Code host:\n  \
             T3CODE_RELAY_URL={origin}\n  \
             T3CODE_HOSTED_APP_URL={origin}\n  \
             T3CODE_CLERK_PUBLISHABLE_KEY=pk_live_{key}\n  \
             T3CODE_CLERK_CLI_OAUTH_CLIENT_ID={cli}\n"
        )
    }
}

impl Opened for OpenT3Connect {
    fn clients(&self) -> Vec<Client> {
        apps::clients(&self.settings.web_origins)
    }

    fn discovery(&self, tenant: &TenantSettings) -> Map<String, Value> {
        let managed = tenant
            .managed_devices
            .is_some_and(|managed| managed.required);
        let mut about = json!({ "version": 1, "name": tenant.name, "push_notifications": false,
            "managed_devices": managed });
        if let Some(gateway) = &self.sealed_push {
            about["sealed_push_gateway"] = gateway.origin().into();
        }
        Map::from_iter([("t3_connect".to_owned(), about)])
    }

    /// T3 Code signs its clients in itself, reads their headers and speaks
    /// over WebSockets.
    fn http_proxy(&self) -> Option<HttpProxyOptions> {
        Some(HttpProxyOptions {
            pass_through: true,
            websockets: true,
            ..HttpProxyOptions::default()
        })
    }

    /// The owner decided on it.  What signs someone in is never compressed.
    fn http_body_zstd(&self) -> bool {
        true
    }

    fn welcome(&self) -> String {
        "This is a T3 Connect server on Agent Uplink. Enter this page's address in a T3 Code app to use it."
            .to_owned()
    }

    fn router(&self, tenant: &Arc<Tenant>) -> Result<Router, String> {
        let web_app_url = self.settings.web_app_url.clone();
        let app = app::App::new(tenant, web_app_url, self.sealed_push.clone())
            .map_err(|_| "the T3 Connect key cannot be used")?;
        Ok(api::router(Arc::new(app)))
    }

    fn warning(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async {
            let error = self.sealed_push.as_ref()?.check().await.err()?;
            Some(format!(
                "the push gateway cannot be used from here now: {error}"
            ))
        })
    }

    fn keeps_name(&self, name: &str) -> bool {
        hooks::is_endpoint_key(name)
    }

    fn seal<'a>(
        &'a self,
        tenant: &'a Tenant,
        address: &'a PublicAddress,
        request: &'a HeldRequest,
    ) -> BoxFuture<'a, Result<Option<HeaderMap>, AccessError>> {
        Box::pin(hooks::seal(tenant, address, request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_for_clerk_is_refused_by_name() {
        let table = Map::from_iter([("clerk".to_owned(), json!({ "issuer": "https://a.test" }))]);
        let error = read(&table).unwrap_err();
        assert!(
            error.starts_with("[adapter.clerk] is not supported"),
            "{error}"
        );
        assert!(read(&Map::new()).is_ok());
    }
}
