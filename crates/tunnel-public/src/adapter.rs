//! What another program's contract needs to be served on top of a tenant.
//!
//! An adapter translates.  Tenants, sign-in, addresses, devices and held
//! requests are the relay's own, and an adapter uses them as they are.

use std::{path::Path, pin::Pin, sync::Arc};

use axum::Router;
use http::HeaderMap;
use serde_json::{Map, Value};
use tunnel_catalog::PublicAddress;
pub use tunnel_http_forward::proxy::Options as HttpProxyOptions;

use crate::{
    identity::AccessError,
    settings::TenantSettings,
    signin::Client,
    store::{HeldRequest, Store, StoreError},
    tenant::Tenant,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One kind of adapter, as a tenant's file names it.
pub trait Adapter: Send + Sync {
    /// `kind` in `[adapter]`.
    fn kind(&self) -> &'static str;

    /// Check the adapter's table and bring it into one spelling.
    ///
    /// # Errors
    /// The first setting that cannot be used.
    fn check(&self, tenant: &TenantSettings, table: &mut Map<String, Value>) -> Result<(), String>;

    /// Read what the table names and be ready to serve one tenant.
    ///
    /// # Errors
    /// Settings or files that cannot be used.
    fn open(
        &self,
        tenant: &TenantSettings,
        table: &Map<String, Value>,
        secrets: &Path,
    ) -> Result<Arc<dyn Opened>, String>;

    /// Delete what is kept about an account whose person was put out.  Its
    /// addresses have ended.
    fn forget<'a>(
        &'a self,
        _store: &'a Store,
        _account: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }

    /// What an operator sets on the other program for a tenant at `origin`.
    fn guide(&self, tenant: &TenantSettings, table: &Map<String, Value>, origin: &str) -> String;
}

/// An adapter at work for one tenant.
pub trait Opened: Send + Sync {
    /// The apps that sign people in here.
    fn clients(&self) -> Vec<Client> {
        Vec::new()
    }

    /// More members of the tenant's OpenID discovery document.
    fn discovery(&self, _tenant: &TenantSettings) -> Map<String, Value> {
        Map::new()
    }

    /// The settings with which the tenant's devices are services of the HTTP
    /// proxy, for a tenant whose file has no `[http_proxy]`.  `None` leaves
    /// them byte streams.
    fn http_proxy(&self) -> Option<HttpProxyOptions> {
        None
    }

    /// Whether the bodies of those services are compressed in the tunnel, for
    /// a tenant whose file does not say.  Not for services that may answer
    /// with a secret beside text that an outsider chose.
    fn http_body_zstd(&self) -> bool {
        false
    }

    /// What the tenant's front page says.
    fn welcome(&self) -> String;

    /// Routes at the tenant's own address, and what answers everything that
    /// is no route.
    ///
    /// # Errors
    /// Keys that cannot be used.
    fn router(&self, tenant: &Arc<Tenant>) -> Result<Router, String>;

    /// What cannot be used from here now, for the operator who sets it up.
    fn warning(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { None })
    }

    /// Whether the adapter gives out names of this form, so that nobody else
    /// may ask for one.
    fn keeps_name(&self, _name: &str) -> bool {
        false
    }

    /// More headers for one delivery of a request that waited, or `None` for
    /// one that is not this adapter's.  Asked before each attempt.
    fn seal<'a>(
        &'a self,
        _tenant: &'a Tenant,
        _address: &'a PublicAddress,
        _request: &'a HeldRequest,
    ) -> BoxFuture<'a, Result<Option<HeaderMap>, AccessError>> {
        Box::pin(async { Ok(None) })
    }
}
