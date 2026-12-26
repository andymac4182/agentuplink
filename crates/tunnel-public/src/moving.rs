//! A whole tenant on its way from one server to another.
//!
//! Its names stay, so its people, their passkeys and their machines notice
//! nothing but a pause.  Tokens and sign-ins come from the tenant's own
//! secret, which therefore comes along.  The two servers do not know of each
//! other: the one it leaves refuses to serve it again, unless it is told that
//! the other one does not.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tunnel_catalog::{AddressAccess, PublicAddress};
use tunnel_connector::SECRET_LEN;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    keys::{KeysError, read_secret},
    store::{Copied, TenantEntry},
};

const VERSION: u32 = 1;

/// The file.  Whoever has it can sign in as anyone of the tenant's and be any
/// of its machines.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Moving {
    version: u32,
    /// All its names are below this one.
    pub domain: String,
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub settings: serde_json::Value,
    pub put_out: u64,
    pub key_generation: u32,
    key: String,
    pub addresses: Vec<MovingAddress>,
    pub records: Vec<Copied>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MovingAddress {
    device: Uuid,
    name: String,
    account: String,
    origin_host: String,
    origin_port: u16,
    access: String,
    hold: String,
    /// Fingerprints of the keys the device has joined with, the one that
    /// counts last.
    pub keys: Vec<String>,
}

impl MovingAddress {
    pub fn new(address: PublicAddress, keys: Vec<String>) -> Self {
        Self {
            device: address.device_id,
            name: address.name,
            account: address.account,
            origin_host: address.origin_host,
            origin_port: address.origin_port,
            access: address.access.as_str().to_owned(),
            hold: address.hold,
            keys,
        }
    }

    /// The address as the catalog has it.  It checks everything but `access`.
    pub fn address(&self, tenant_id: Uuid, generation: u32) -> Result<PublicAddress, String> {
        Ok(PublicAddress {
            tenant_id,
            device_id: self.device,
            name: self.name.clone(),
            account: self.account.clone(),
            origin_host: self.origin_host.clone(),
            origin_port: self.origin_port,
            access: AddressAccess::parse(&self.access)
                .ok_or_else(|| format!("nobody knows the access {}", self.access))?,
            hold: self.hold.clone(),
            generation,
        })
    }
}

impl Moving {
    pub fn new(
        (domain, entry): (&str, &TenantEntry),
        (key_generation, key): (u32, &[u8; SECRET_LEN]),
        addresses: Vec<MovingAddress>,
        records: Vec<Copied>,
    ) -> Self {
        Self {
            version: VERSION,
            domain: domain.to_owned(),
            id: entry.id,
            created_at: entry.created_at,
            settings: entry.settings.clone(),
            put_out: entry.put_out,
            key_generation,
            key: URL_SAFE_NO_PAD.encode(key),
            addresses,
            records,
        }
    }

    pub fn write(&self) -> Result<Zeroizing<String>, String> {
        serde_json::to_string(self)
            .map(Zeroizing::new)
            .map_err(|error| error.to_string())
    }

    pub fn read(text: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Versioned {
            version: u32,
        }
        // Never what is in it: it may be a secret.
        let unreadable = |_| "this is not the file of a tenant, or it is damaged".to_owned();
        let Versioned { version } = serde_json::from_str(text).map_err(unreadable)?;
        if version != VERSION {
            return Err(format!(
                "the file is of version {version}, and this program reads {VERSION}"
            ));
        }
        serde_json::from_str(text).map_err(unreadable)
    }

    pub fn key(&self) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeysError> {
        read_secret(&self.key)
    }
}
