//! What another program's contract needs to be served on top of a tenant.
//!
//! An adapter translates.  Tenants, sign-in, addresses, devices and held
//! requests are the relay's own, and an adapter uses them as they are.

use std::{path::Path, pin::Pin, sync::Arc};

use axum::Router;
use http::HeaderMap;
use serde_json::{Map, Value};
use tunnel_catalog::PublicAddress;

use crate::{
    identity::{AccessError, Person},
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

    /// People who come with tokens of another issuer.
    fn people(&self) -> Option<Arc<dyn ForeignPeople>> {
        None
    }

    /// More members of the tenant's OpenID discovery document.
    fn discovery(&self, _tenant: &TenantSettings) -> Map<String, Value> {
        Map::new()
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

/// An issuer that signs people in elsewhere.
pub trait ForeignPeople: Send + Sync {
    fn issuer(&self) -> &str;

    /// Whether the operator let this person in by the issuer's id of them.
    fn admits(&self, subject: &str) -> bool;

    /// The issuer's id of the person behind a token.  `app` when it has to be
    /// one that an app of theirs holds.
    fn subject<'a>(
        &'a self,
        token: &'a str,
        app: bool,
    ) -> BoxFuture<'a, Result<String, AccessError>>;

    /// Whether [`Self::person`] can be asked.
    fn knows_people(&self) -> bool;

    fn person<'a>(&'a self, subject: &'a str) -> BoxFuture<'a, Result<Person, AccessError>>;
}
