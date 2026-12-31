//! What T3 Connect's contract keeps beside the relay's own records.

mod account;
mod activity;
mod endpoint;
mod host_request;

use std::ops::Deref;

use tunnel_public::store::{ATTEMPTS, Batch, Loaded, Store, StoreError, digest, encode};

pub use account::{
    Account, Credential, Environment, EnvironmentIdentity, EnvironmentOwner, LinkChange, LinkMode,
    LinkOutcome, TunnelOwner, UnlinkOutcome,
};
pub use activity::Device;
pub(crate) use endpoint::{Allocation, Endpoint};
pub use host_request::{CreateOutcome, HostRequest, NewHostRequest, TransitionOutcome};

/// The store of one tenant, with this contract's records in it.
#[derive(Clone)]
pub struct Records(pub Store);

impl Deref for Records {
    type Target = Store;

    fn deref(&self) -> &Store {
        &self.0
    }
}
