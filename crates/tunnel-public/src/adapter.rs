//! What another program's contract needs to be served on top of a tenant.
//!
//! An adapter translates.  Tenants, sign-in, addresses, devices and held
//! requests are the relay's own, and an adapter uses them as they are.

use std::{path::Path, pin::Pin, sync::Arc};

use axum::Router;
use http::HeaderMap;
use serde_json::{Map, Value};
use tunnel_catalog::{AddressAccess, PublicAddress};
use tunnel_connector::LoopbackOrigin;
pub use tunnel_http_forward::proxy::Options as HttpProxyOptions;
use uuid::Uuid;

use crate::{
    identity::{AccessError, Person},
    settings::TenantSettings,
    signin::Client,
    store::{HeldRequest, Store, StoreError},
    tenant::Tenant,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The checked service a device asks the host policy to authorize.
#[derive(Clone, Copy, Debug)]
pub struct NativeEnrollmentRequest<'a> {
    pub device: Uuid,
    pub fingerprint: &'a str,
    pub name: &'a str,
    pub origin: LoopbackOrigin,
    pub access: AddressAccess,
    pub webhooks: Option<&'a str>,
}

/// The identity and exact service exposure authorized by a host.
///
/// The relay requires each exposure field to equal the checked request before
/// it reserves an address or issues a connector token. The person must already
/// be remembered in the tenant's identity store; enrollment does not create or
/// restore identity records.
#[derive(Clone, Debug)]
pub struct NativeEnrollmentAuthorization {
    pub person: Person,
    pub device: Uuid,
    pub fingerprint: String,
    pub name: String,
    pub origin: LoopbackOrigin,
    pub access: AddressAccess,
    pub webhooks: Option<String>,
}

/// A host policy could not authenticate the bearer or could not answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeEnrollmentError {
    /// The bearer or the requested service is not authorized.
    Rejected,
    /// The policy could not make a decision now.
    Unavailable,
}

/// Host supplied policy for authenticated native enrollment.
///
/// `trusted_issuer` must be the exact normalized issuer represented by
/// `Person::issuer`. The policy must validate the bearer for this tenant and
/// authorize the complete requested exposure, including the loopback origin,
/// public access level and held webhook path. Its returned authorization is
/// checked against the request before the relay issues a token. Return a
/// `Person::seen_at` no earlier than the authentication represented by this
/// bearer; the relay uses it to reject credentials predating sign-out. Never
/// log or include the bearer in an error.
pub trait NativeEnrollmentPolicy: Send + Sync {
    fn trusted_issuer(&self) -> &str;

    fn authorize<'a>(
        &'a self,
        bearer: &'a str,
        request: NativeEnrollmentRequest<'a>,
    ) -> BoxFuture<'a, Result<NativeEnrollmentAuthorization, NativeEnrollmentError>>;
}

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
    /// A policy for authenticated native enrollment. `None` keeps the route
    /// closed; existing passkey and device-code enrollment remains available.
    fn native_enrollment_policy(&self) -> Option<&dyn NativeEnrollmentPolicy> {
        None
    }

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
