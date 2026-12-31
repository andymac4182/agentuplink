//! Initial catalog provisioning, fixture seeding and cleanup, and day-2
//! tenant/user/device/credential/service mutations.
use std::collections::HashSet;

use chrono::{DateTime, Utc};
use redis_transport::Request;
use uuid::Uuid;

use super::{
    LUA_DAY2_PRECONDITIONS, LUA_DECIMAL_HELPERS, MAX_CLEANUP_KEYS, MAX_FIXTURE_RECORDS,
    MAX_SEED_SCAN_KEYS, NAMESPACE_UNPROVISIONED, REDIS_OPERATION_TIMEOUT, RedisCatalog,
    SCRIPT_ADD_CREDENTIAL_BODY, SCRIPT_ADD_DEVICE_BODY, SCRIPT_ADD_SERVICE_BODY,
    SCRIPT_ADD_TENANT_BODY, SCRIPT_ADD_USER_BODY, SCRIPT_REPLACE_DEVICE_KEY_BODY,
    SCRIPT_REPLACE_SERVICE_CAPABILITIES_BODY, SCRIPT_RESERVE_AND_WRITE_SEED,
    SCRIPT_SEED_CREDENTIAL, SCRIPT_UPSERT_GRANT_BODY, SEED_ROLLBACK_INCOMPLETE,
    SEED_WRITE_ROLLED_BACK, bool_string, bound_run_id, command, datetime_micros, indexed_group_id,
    is_fixture_namespace, parse_u64_decimal, recovery::open_recovery_connection,
};
use crate::{
    CatalogError, CatalogFixture, CredentialRecord, DeviceKeyReplacement, FixtureDevice, GrantSpec,
    MembershipRecord, PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord,
    memory::valid_fingerprint, types::valid_principal_identity,
};

/// Outcome of the one-shot seed reservation script, mapped to a caller's own
/// refusal wording by the fixture seed and the operator bootstrap.
#[derive(Debug)]
pub(super) enum NamespaceReservation {
    Reserved,
    AlreadyReserved,
    Occupied,
    ScanBound,
}

/// The operation list of the seed script (task row M6-C35): each entry is
/// its kind, its key count, its argument count, the keys, then the
/// arguments, flattened into the script's `ARGV`.
#[derive(Default)]
pub(super) struct SeedOperations(pub(super) Vec<String>);

impl SeedOperations {
    /// One plain Redis command; its first argument is the command name.
    pub(super) fn command(&mut self, command: &[&str]) {
        let args: Vec<String> = command.iter().map(|part| (*part).to_owned()).collect();
        self.push("cmd", &[], &args);
    }

    pub(super) fn push(&mut self, kind: &str, keys: &[String], args: &[String]) {
        self.0.push(kind.to_owned());
        self.0.push(keys.len().to_string());
        self.0.push(args.len().to_string());
        self.0.extend(keys.iter().cloned());
        self.0.extend(args.iter().cloned());
    }
}

impl RedisCatalog {
    /// Operator bootstrap: write the first tenant-scoped authority records into
    /// a namespace whose configured incarnation is active and which holds
    /// nothing else (task row M6-C21).
    ///
    /// It shares every rule with the fixture seed rather than restating any:
    /// the same `validate_fixture` relationship and bound checks, the same
    /// one-shot reservation script and key, and the same record writer,
    /// credential-fingerprint uniqueness script and grant upsert.  What differs
    /// is the precondition: the fixture seed accepts only disposable
    /// `test-`/`fixture-` namespaces, while this accepts any valid namespace but
    /// first requires the same active-incarnation and Redis-run check `serve`
    /// applies at startup, so records are never written where a relay could
    /// not start.  The reservation key is the existing `meta:fixture_seeded`
    /// marker because the recovery snapshot schema already classifies it; a
    /// new marker would make every provisioned namespace unobservable by
    /// `recovery-observe`.
    ///
    /// The reservation and every record are written by one script (task row
    /// M6-C35): a refusal or a Redis error part-way is rolled back inside
    /// that script, so the namespace is either fully provisioned (and a
    /// second run is refused) or left exactly as activated, and a rerun on
    /// the same namespace is possible.
    pub async fn provision_initial_catalog(
        &self,
        records: &CatalogFixture,
    ) -> Result<(), CatalogError> {
        validate_fixture(records)?;
        self.ensure_active_incarnation().await?;
        match self.reserve_and_write_seed(records).await? {
            NamespaceReservation::Reserved => Ok(()),
            NamespaceReservation::AlreadyReserved => {
                Err(CatalogError::Conflict("namespace was already provisioned"))
            }
            NamespaceReservation::Occupied => Err(CatalogError::Conflict(
                "namespace holds records other than its active incarnation",
            )),
            NamespaceReservation::ScanBound => Err(CatalogError::Conflict("namespace scan bound")),
        }
    }

    /// `serve`'s provisioning fence (task row M6-C34): refuse a namespace
    /// whose incarnation is active but which `provision-catalog` (or the
    /// fixture seed) has not reserved.  The reservation key is written only
    /// by the atomic provisioning script, together with every record, and
    /// nothing removes it, so its presence is exactly "provisioning
    /// completed".  A relay started between `activate-first-incarnation` and
    /// `provision-catalog` therefore stops before it can write any key --
    /// owner leases, continuity tokens, cluster records -- that would make
    /// provisioning refuse the namespace as occupied.
    pub async fn ensure_provisioned(&self) -> Result<(), CatalogError> {
        let mut command = command::command("GET");
        command.arg(self.fixture_seed_guard_key());
        let reserved: Option<String> = self.shared.connection.query(&command).await?;
        match reserved.as_deref() {
            Some("1") => Ok(()),
            _ => Err(CatalogError::Conflict(NAMESPACE_UNPROVISIONED)),
        }
    }

    /// Day-2 catalog change (task row M6-C31): add one user, bound to one
    /// issuer identity, as a member of one existing tenant.
    ///
    /// One Lua script checks and writes everything, so the change is atomic:
    /// the namespace must already be provisioned (`meta:fixture_seeded`, so a
    /// day-2 write can never make `provision-catalog` refuse a namespace it
    /// has not run on yet), the configured incarnation and Redis run must be
    /// the active ones (the fence `serve` applies), the tenant must be active,
    /// and the user, the identity and the membership must all be new.  A
    /// duplicate of any of them is refused and nothing is written; nothing
    /// existing is ever overwritten.  The key layout and fields are exactly
    /// those `write_seed_records` writes, and the catalog generation advances
    /// as for every other catalog mutation.  The incarnation and run keys
    /// are read, never written.
    pub async fn add_user(
        &self,
        user: &UserRecord,
        identity: &PrincipalIdentity,
        membership: &MembershipRecord,
    ) -> Result<(), CatalogError> {
        let (keys, args) = self.add_user_call(user, identity, membership)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_USER_BODY}"),
                &keys,
                &args,
            )
            .await?;
        day2_reply(&reply)
    }

    /// Day-2 catalog change: add one tenant together with its first user.
    ///
    /// The tenant and everything [`Self::add_user`] writes are one script
    /// with that method's preconditions, so a tenant without a member cannot
    /// be left behind.  The tenant must be new: an existing one, active or
    /// not, is refused and never changed.
    pub async fn add_tenant(
        &self,
        tenant: &TenantRecord,
        user: &UserRecord,
        identity: &PrincipalIdentity,
        membership: &MembershipRecord,
    ) -> Result<(), CatalogError> {
        if tenant.tenant_id.is_nil() || membership.tenant_id != tenant.tenant_id || !tenant.active {
            return Err(CatalogError::InvalidInput("tenant addition"));
        }
        let (keys, args) = self.add_user_call(user, identity, membership)?;
        let mut keys = keys.to_vec();
        keys.push(self.tenants_index());
        let mut args = args.to_vec();
        args.push(tenant.display_name.clone());
        let reply: Vec<String> = self
            .eval(
                &format!(
                    "{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_TENANT_BODY}{SCRIPT_ADD_USER_BODY}"
                ),
                &keys,
                &args,
            )
            .await?;
        day2_reply(&reply)
    }

    pub(super) fn add_user_call(
        &self,
        user: &UserRecord,
        identity: &PrincipalIdentity,
        membership: &MembershipRecord,
    ) -> Result<([String; 12], [String; 9]), CatalogError> {
        validate_user_addition(user, identity, membership)?;
        let incarnation = self.configured_incarnation()?;
        let identity_key = self.identity_key(&identity.issuer, &identity.subject);
        Ok((
            [
                self.fixture_seed_guard_key(),
                self.active_incarnation_key(),
                self.redis_run_id_key(),
                self.catalog_generation_key(),
                self.tenant_key(membership.tenant_id),
                self.user_key(user.user_id),
                identity_key.clone(),
                self.membership_key(membership.tenant_id, user.user_id),
                self.users_index(),
                self.identities_index(),
                self.memberships_index(membership.tenant_id),
                self.user_tenants_index(user.user_id),
            ],
            [
                incarnation.to_owned(),
                bound_run_id().to_owned(),
                membership.tenant_id.to_string(),
                user.user_id.to_string(),
                user.display_name.clone(),
                identity.issuer.clone(),
                identity.subject.clone(),
                membership.role.as_str().to_owned(),
                identity_key,
            ],
        ))
    }

    /// Day-2 catalog change (M6-C31): add one device, owned by an existing
    /// active member of an existing active tenant, with its one credential.
    ///
    /// Device and credential are written by one script, with the same
    /// preconditions as [`Self::add_user`].  The device must be new in its
    /// tenant (a revoked device is not reused: its owner epoch and version
    /// must never go backwards), and the SPKI pin must not be bound to any
    /// credential, as `SCRIPT_SEED_CREDENTIAL` requires.  The owner epoch is
    /// created with `SETNX`, exactly as the seed does.
    pub async fn add_device(
        &self,
        device: &FixtureDevice,
        credential: &CredentialRecord,
    ) -> Result<(), CatalogError> {
        let (keys, args) = self.add_device_call(device, credential)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_DEVICE_BODY}"),
                &keys,
                &args,
            )
            .await?;
        day2_reply(&reply)
    }

    pub(super) fn add_device_call(
        &self,
        device: &FixtureDevice,
        credential: &CredentialRecord,
    ) -> Result<([String; 12], [String; 12]), CatalogError> {
        validate_device_addition(device, credential)?;
        let incarnation = self.configured_incarnation()?;
        let credential_key = self.credential_key(
            credential.tenant_id,
            credential.device_id,
            credential.credential_id,
        );
        Ok((
            [
                self.fixture_seed_guard_key(),
                self.active_incarnation_key(),
                self.redis_run_id_key(),
                self.catalog_generation_key(),
                self.tenant_key(device.tenant_id),
                self.membership_key(device.tenant_id, device.owner_user_id),
                self.device_key(device.tenant_id, device.device_id),
                self.devices_index(device.tenant_id),
                self.owner_epoch_key(device.tenant_id, device.device_id),
                credential_key.clone(),
                self.fingerprint_index(&credential.spki_fingerprint),
                self.credentials_index(device.tenant_id, device.device_id),
            ],
            [
                incarnation.to_owned(),
                bound_run_id().to_owned(),
                device.tenant_id.to_string(),
                device.device_id.to_string(),
                device.owner_user_id.to_string(),
                device.display_name.clone(),
                credential.credential_id.to_string(),
                credential.spki_fingerprint.clone(),
                credential.serial.clone().unwrap_or_default(),
                datetime_micros(credential.not_before)?.to_string(),
                datetime_micros(credential.expires_at)?.to_string(),
                credential_key,
            ],
        ))
    }

    /// Day-2 catalog change for same-device credential renewal (M6-C56,
    /// option (b)).  The successor is added to the existing credential set
    /// while the predecessor is shortened to the explicit overlap deadline.
    /// All scope, validity, uniqueness, and overlap checks happen in one Lua
    /// transaction; neither grants nor the device epoch/version are touched.
    ///
    /// The predecessor's effective expiry is the overlap marker.  A second
    /// live credential is therefore rejected while the first overlap is in
    /// force, without adding a new durable key or recovery-schema field.
    pub async fn add_credential(
        &self,
        owner_user_id: Uuid,
        previous_credential_id: Uuid,
        credential: &CredentialRecord,
        overlap_until: DateTime<Utc>,
    ) -> Result<(), CatalogError> {
        validate_credential_rotation_input(owner_user_id, previous_credential_id, credential)?;
        let not_before = datetime_micros(credential.not_before)?;
        let expires = datetime_micros(credential.expires_at)?;
        let overlap = datetime_micros(overlap_until)?;
        let incarnation = self.configured_incarnation()?;
        let candidate_key = self.credential_key(
            credential.tenant_id,
            credential.device_id,
            credential.credential_id,
        );
        let candidate_fingerprint_key = self.fingerprint_index(&credential.spki_fingerprint);
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_ADD_CREDENTIAL_BODY}"),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.tenant_key(credential.tenant_id),
                    self.membership_key(credential.tenant_id, owner_user_id),
                    self.device_key(credential.tenant_id, credential.device_id),
                    self.credential_key(
                        credential.tenant_id,
                        credential.device_id,
                        previous_credential_id,
                    ),
                    candidate_key,
                    candidate_fingerprint_key,
                    self.credentials_index(credential.tenant_id, credential.device_id),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    owner_user_id.to_string(),
                    credential.tenant_id.to_string(),
                    credential.device_id.to_string(),
                    previous_credential_id.to_string(),
                    credential.credential_id.to_string(),
                    credential.spki_fingerprint.clone(),
                    credential.serial.clone().unwrap_or_default(),
                    not_before.to_string(),
                    expires.to_string(),
                    overlap.to_string(),
                    self.prefix.to_string(),
                    self.max_list_items.to_string(),
                ],
            )
            .await?;
        credential_rotation_reply(&reply)
    }

    /// Day-2 catalog change: `credential` becomes the only usable one of an
    /// existing active device, and every other one is revoked, in one script.
    /// For a device that proved, beside its key, that it may join as this one.
    ///
    /// The key a device has already changes nothing.  A key that was revoked
    /// is refused, so of two that take turns the newer stays.
    pub async fn replace_device_key(
        &self,
        credential: &CredentialRecord,
    ) -> Result<DeviceKeyReplacement, CatalogError> {
        validate_credential_record(credential)?;
        let incarnation = self.configured_incarnation()?;
        let (tenant, device) = (credential.tenant_id, credential.device_id);
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!(
                    "{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_REPLACE_DEVICE_KEY_BODY}"
                ),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.tenant_key(tenant),
                    self.device_key(tenant, device),
                    self.credential_key(tenant, device, credential.credential_id),
                    self.fingerprint_index(&credential.spki_fingerprint),
                    self.credentials_index(tenant, device),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    tenant.to_string(),
                    device.to_string(),
                    credential.credential_id.to_string(),
                    credential.spki_fingerprint.clone(),
                    credential.serial.clone().unwrap_or_default(),
                    datetime_micros(credential.not_before)?.to_string(),
                    datetime_micros(credential.expires_at)?.to_string(),
                    self.credential_key(tenant, device, Uuid::nil())
                        .trim_end_matches(&Uuid::nil().to_string())
                        .to_owned(),
                    self.max_list_items.to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("unchanged") => Ok(DeviceKeyReplacement::Unchanged),
            Some("superseded") => Ok(DeviceKeyReplacement::Superseded),
            Some("bound") => Err(CatalogError::Conflict(
                "the device has used up its credential records",
            )),
            Some("ok") => Ok(DeviceKeyReplacement::Replaced),
            _ => Err(day2_reply(&reply).err().unwrap_or_else(|| {
                CatalogError::Serialization("invalid Redis key replacement reply".into())
            })),
        }
    }

    /// Day-2 catalog change (M6-C31): add one service to an existing active
    /// device, with the preconditions of [`Self::add_user`].  The service
    /// must be new; its record is the seed's layout at version 1.
    pub async fn add_service(&self, service: &ServiceSpec) -> Result<(), CatalogError> {
        let (keys, args) = self.add_service_call(service)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_SERVICE_BODY}"),
                &keys,
                &args,
            )
            .await?;
        day2_reply(&reply)
    }

    pub(super) fn add_service_call(
        &self,
        service: &ServiceSpec,
    ) -> Result<(Vec<String>, [String; 8]), CatalogError> {
        validate_service_addition(service)?;
        let incarnation = self.configured_incarnation()?;
        let mut keys = vec![
            self.fixture_seed_guard_key(),
            self.active_incarnation_key(),
            self.redis_run_id_key(),
            self.catalog_generation_key(),
            self.tenant_key(service.tenant_id),
            self.device_key(service.tenant_id, service.device_id),
            self.service_key(service.tenant_id, service.device_id, service.service_id),
            self.services_index(service.tenant_id, service.device_id),
        ];
        if let Some(group) = indexed_group_id(&service.capabilities) {
            keys.push(self.exit_node_group_key(service.tenant_id, service.service_id, group));
        }
        Ok((
            keys,
            [
                incarnation.to_owned(),
                bound_run_id().to_owned(),
                service.tenant_id.to_string(),
                service.device_id.to_string(),
                service.service_id.to_string(),
                service.service_type.clone(),
                service.display_name.clone(),
                serde_json::to_string(&service.capabilities)?,
            ],
        ))
    }

    /// Replace the capabilities of an existing service of an active device
    /// (M6-C867), and return its new version. `read` is the record the new
    /// capabilities were made from; if another writer changed it since,
    /// nothing is written. The exit group is indexed, so it cannot change
    /// here.
    pub async fn replace_service_capabilities(
        &self,
        read: &ServiceSpec,
        capabilities: &serde_json::Value,
    ) -> Result<u64, CatalogError> {
        if !capabilities.is_object()
            || capabilities.get("exit_node_group_id") != read.capabilities.get("exit_node_group_id")
        {
            return Err(CatalogError::InvalidInput("service capabilities"));
        }
        let reply: Vec<String> = self
            .eval(
                &format!(
                    "{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_REPLACE_SERVICE_CAPABILITIES_BODY}"
                ),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.tenant_key(read.tenant_id),
                    self.device_key(read.tenant_id, read.device_id),
                    self.service_key(read.tenant_id, read.device_id, read.service_id),
                ],
                &[
                    self.configured_incarnation()?.to_owned(),
                    bound_run_id().to_owned(),
                    read.version.to_string(),
                    serde_json::to_string(capabilities)?,
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("none") => Err(CatalogError::NotFound),
            Some("changed") => Err(CatalogError::Conflict(
                "the service changed while this command ran; run it again",
            )),
            Some("ok") if reply.len() == 2 => parse_u64_decimal(&reply[1]),
            _ => Err(day2_reply(&reply).err().unwrap_or_else(|| {
                CatalogError::Serialization("invalid Redis service change reply".into())
            })),
        }
    }

    /// Whether a device record exists and is active (M6-C31): `None` when it
    /// does not exist.  `set-grant` refuses a device that is not active,
    /// because `upsert_grant` requires only that the device exists and a
    /// grant on a revoked device authorizes nothing.
    pub async fn device_active(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
    ) -> Result<Option<bool>, CatalogError> {
        let mut command = command::command("HGET");
        command
            .arg(self.device_key(tenant_id, device_id))
            .arg("active");
        let active: Option<String> = self.shared.connection.query(&command).await?;
        Ok(active.map(|value| value == "1"))
    }

    /// Read one service record (M6-C31), so a grant can be checked against
    /// the service type and operations it will authorize.  `None` when the
    /// record does not exist.
    pub async fn read_service(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
    ) -> Result<Option<ServiceSpec>, CatalogError> {
        let mut command = command::command("HMGET");
        command
            .arg(self.service_key(tenant_id, device_id, service_id))
            .arg("service_type")
            .arg("display_name")
            .arg("capabilities")
            .arg("version")
            .arg("active");
        let fields: Vec<Option<String>> = self.shared.connection.query(&command).await?;
        let [service_type, display_name, capabilities, version, active] = fields.as_slice() else {
            return Err(CatalogError::Serialization(
                "invalid Redis service reply".into(),
            ));
        };
        let Some(service_type) = service_type else {
            return Ok(None);
        };
        Ok(Some(ServiceSpec {
            tenant_id,
            device_id,
            service_id,
            service_type: service_type.clone(),
            display_name: display_name.clone().unwrap_or_default(),
            capabilities: serde_json::from_str(capabilities.as_deref().unwrap_or("{}"))?,
            version: parse_u64_decimal(version.as_deref().unwrap_or("0"))?,
            active: active.as_deref() == Some("1"),
        }))
    }

    /// Take the one-shot seed reservation of a namespace holding nothing but
    /// its active incarnation, Redis run binding and, when a relay already
    /// served it, that relay's continuity token (M6-C65), **and** write every
    /// record of `fixture`, in one script (task row M6-C35).
    ///
    /// The script proves the namespace empty, applies the seed's writes in
    /// order -- the record hashes and indexes, then each credential through
    /// `SCRIPT_SEED_CREDENTIAL`'s body and each grant through
    /// `SCRIPT_UPSERT_GRANT_BODY`'s, unchanged -- and sets the reservation
    /// last.  A sub-script refusal or a Redis error raised part-way (caught
    /// with `pcall`) deletes every key the namespace did not hold before the
    /// script started, which is exactly what the script wrote: no other
    /// client runs while it does.  So a namespace is either reserved with its
    /// complete records or left as it was.
    pub(super) async fn reserve_and_write_seed(
        &self,
        fixture: &CatalogFixture,
    ) -> Result<NamespaceReservation, CatalogError> {
        let ops = self.seed_operations(fixture)?;
        let mut args = vec![self.prefix.to_string(), MAX_SEED_SCAN_KEYS.to_string()];
        args.extend(ops);
        let reply: Vec<String> = self
            .eval(
                &seed_script(),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.continuity_key(),
                    self.catalog_generation_key(),
                ],
                &args,
            )
            .await?;
        seed_reply(&reply)
    }

    /// Remove all records from a bounded fixture namespace, deleting the
    /// one-shot seed reservation last. This explicit teardown is the only
    /// operation that makes a fixture namespace reusable. It is intentionally
    /// guarded so production namespaces cannot be erased accidentally.
    pub async fn cleanup_fixture_namespace(&self) -> Result<(), CatalogError> {
        if !is_fixture_namespace(&self.shared.namespace) {
            return Err(CatalogError::InvalidInput("fixture namespace"));
        }
        let mut connection = open_recovery_connection(self).await?;
        let guard_key = self.fixture_seed_guard_key();
        let mut cursor = 0_u64;
        let mut keys = Vec::new();
        loop {
            let request = Request::new("SCAN")
                .arg(cursor.to_string())
                .arg("MATCH")
                .arg(format!("{}*", self.prefix))
                .arg("COUNT")
                .number(256);
            let reply = connection.run(request, REDIS_OPERATION_TIMEOUT).await?;
            let (next, mut batch): (u64, Vec<String>) = command::decode(reply.value())?;
            batch.retain(|key| key != &guard_key);
            keys.append(&mut batch);
            if keys.len() > MAX_CLEANUP_KEYS {
                return Err(CatalogError::Conflict("fixture cleanup bound"));
            }
            if next == 0 {
                break;
            }
            cursor = next;
        }
        // The verified connection can delete fixture keys above the shared
        // queue's byte limit. Keep the reservation until every batch succeeds.
        for batch in keys.chunks(128) {
            let delete = Request::new("DEL").args(batch);
            let reply = connection.run(delete, REDIS_OPERATION_TIMEOUT).await?;
            command::decode::<i64>(reply.value())?;
        }
        let delete_guard = Request::new("DEL").arg(&guard_key);
        let reply = connection
            .run(delete_guard, REDIS_OPERATION_TIMEOUT)
            .await?;
        command::decode::<i64>(reply.value())?;
        Ok(())
    }

    /// Every write of an already-validated seed, encoded for
    /// `SCRIPT_RESERVE_AND_WRITE_SEED` (task row M6-C35).  Shared by the
    /// fixture seed and the operator bootstrap so both write exactly one key
    /// layout: the record hashes and indexes, one catalog generation step for
    /// them, then each credential and each grant with exactly the keys and
    /// arguments their stand-alone scripts take.
    pub(super) fn seed_operations(
        &self,
        fixture: &CatalogFixture,
    ) -> Result<Vec<String>, CatalogError> {
        let mut ops = SeedOperations::default();
        for tenant in &fixture.tenants {
            ops.command(&[
                "HSET",
                &self.tenant_key(tenant.tenant_id),
                "tenant_id",
                &tenant.tenant_id.to_string(),
                "display_name",
                &tenant.display_name,
                "active",
                bool_string(tenant.active),
            ]);
            ops.command(&["SADD", &self.tenants_index(), &tenant.tenant_id.to_string()]);
        }
        for user in &fixture.users {
            ops.command(&[
                "HSET",
                &self.user_key(user.user_id),
                "user_id",
                &user.user_id.to_string(),
                "display_name",
                &user.display_name,
            ]);
            ops.command(&["SADD", &self.users_index(), &user.user_id.to_string()]);
        }
        for identity in &fixture.identities {
            let key = self.identity_key(&identity.issuer, &identity.subject);
            ops.command(&[
                "HSET",
                &key,
                "issuer",
                &identity.issuer,
                "subject",
                &identity.subject,
                "user_id",
                &identity.user_id.to_string(),
            ]);
            ops.command(&["SADD", &self.identities_index(), &key]);
        }
        for membership in &fixture.memberships {
            ops.command(&[
                "HSET",
                &self.membership_key(membership.tenant_id, membership.user_id),
                "tenant_id",
                &membership.tenant_id.to_string(),
                "user_id",
                &membership.user_id.to_string(),
                "role",
                membership.role.as_str(),
                "active",
                bool_string(membership.active),
            ]);
            ops.command(&[
                "SADD",
                &self.memberships_index(membership.tenant_id),
                &membership.user_id.to_string(),
            ]);
            ops.command(&[
                "SADD",
                &self.user_tenants_index(membership.user_id),
                &membership.tenant_id.to_string(),
            ]);
        }
        for device in &fixture.devices {
            let key = self.device_key(device.tenant_id, device.device_id);
            let last_seen = device
                .last_seen_at
                .map(datetime_micros)
                .transpose()?
                .map_or_else(String::new, |value| value.to_string());
            ops.command(&[
                "HSET",
                &key,
                "tenant_id",
                &device.tenant_id.to_string(),
                "device_id",
                &device.device_id.to_string(),
                "owner_user_id",
                &device.owner_user_id.to_string(),
                "display_name",
                &device.display_name,
                "active",
                bool_string(device.active),
                "last_seen_at_us",
                &last_seen,
            ]);
            ops.command(&["HSETNX", &key, "device_version", "1"]);
            ops.command(&[
                "SETNX",
                &self.owner_epoch_key(device.tenant_id, device.device_id),
                "0",
            ]);
            ops.command(&[
                "SADD",
                &self.devices_index(device.tenant_id),
                &device.device_id.to_string(),
            ]);
        }
        for service in &fixture.services {
            ops.command(&[
                "HSET",
                &self.service_key(service.tenant_id, service.device_id, service.service_id),
                "tenant_id",
                &service.tenant_id.to_string(),
                "device_id",
                &service.device_id.to_string(),
                "service_id",
                &service.service_id.to_string(),
                "service_type",
                &service.service_type,
                "display_name",
                &service.display_name,
                "capabilities",
                &serde_json::to_string(&service.capabilities)?,
                "version",
                &service.version.to_string(),
                "active",
                bool_string(service.active),
            ]);
            ops.command(&[
                "SADD",
                &self.services_index(service.tenant_id, service.device_id),
                &service.service_id.to_string(),
            ]);
            if let Some(group) = indexed_group_id(&service.capabilities) {
                ops.command(&[
                    "SADD",
                    &self.exit_node_group_key(service.tenant_id, service.service_id, group),
                    &service.device_id.to_string(),
                ]);
            }
        }
        ops.push("gen", &[], &[]);
        for credential in &fixture.credentials {
            let (keys, args) = self.seed_credential_call(credential)?;
            ops.push("credential", &keys, &args);
        }
        let at_us = datetime_micros(Utc::now())?;
        for grant in &fixture.grants {
            let (keys, args) = self.upsert_grant_call(grant, at_us)?;
            ops.push("grant", &keys, &args);
        }
        Ok(ops.0)
    }

    /// The keys and arguments of `SCRIPT_SEED_CREDENTIAL` for one credential,
    /// run inside the seed script (task row M6-C35).
    pub(super) fn seed_credential_call(
        &self,
        credential: &CredentialRecord,
    ) -> Result<(Vec<String>, Vec<String>), CatalogError> {
        let not_before = datetime_micros(credential.not_before)?;
        let expires = datetime_micros(credential.expires_at)?;
        let revoked = credential
            .revoked_at
            .map(datetime_micros)
            .transpose()?
            .map_or_else(String::new, |value| value.to_string());
        Ok((
            vec![
                self.credential_key(
                    credential.tenant_id,
                    credential.device_id,
                    credential.credential_id,
                ),
                self.fingerprint_index(&credential.spki_fingerprint),
                self.credentials_index(credential.tenant_id, credential.device_id),
                self.catalog_generation_key(),
            ],
            vec![
                credential.tenant_id.to_string(),
                credential.device_id.to_string(),
                credential.credential_id.to_string(),
                credential.spki_fingerprint.clone(),
                credential.serial.clone().unwrap_or_default(),
                not_before.to_string(),
                expires.to_string(),
                revoked,
                bool_string(credential.active).into(),
                self.prefix.to_string(),
            ],
        ))
    }

    /// The keys and arguments of `SCRIPT_UPSERT_GRANT_BODY` for one grant at
    /// `at_us`, shared by [`Catalog::upsert_grant`] and the seed script.
    pub(super) fn upsert_grant_call(
        &self,
        spec: &GrantSpec,
        at_us: i64,
    ) -> Result<(Vec<String>, Vec<String>), CatalogError> {
        let permissions = serde_json::to_string(&spec.permissions)?;
        let constraints = serde_json::to_string(&spec.constraints)?;
        let expires = spec
            .expires_at
            .map(datetime_micros)
            .transpose()?
            .map_or_else(String::new, |value| value.to_string());
        Ok((
            vec![
                self.grant_key(
                    spec.tenant_id,
                    spec.principal_id,
                    spec.device_id,
                    spec.service_id,
                ),
                self.membership_key(spec.tenant_id, spec.principal_id),
                self.tenant_key(spec.tenant_id),
                self.device_key(spec.tenant_id, spec.device_id),
                self.service_key(spec.tenant_id, spec.device_id, spec.service_id),
                self.grants_device_index(spec.tenant_id, spec.device_id),
                self.catalog_generation_key(),
            ],
            vec![
                at_us.to_string(),
                permissions,
                constraints,
                expires,
                bool_string(spec.active).into(),
            ],
        ))
    }
}

pub(crate) fn validate_fixture(fixture: &CatalogFixture) -> Result<(), CatalogError> {
    let total = fixture.tenants.len()
        + fixture.users.len()
        + fixture.identities.len()
        + fixture.memberships.len()
        + fixture.devices.len()
        + fixture.credentials.len()
        + fixture.services.len()
        + fixture.grants.len();
    if total > MAX_FIXTURE_RECORDS {
        return Err(CatalogError::InvalidInput("fixture size"));
    }
    let tenants: HashSet<_> = fixture
        .tenants
        .iter()
        .map(|record| record.tenant_id)
        .collect();
    let users: HashSet<_> = fixture.users.iter().map(|record| record.user_id).collect();
    if tenants.len() != fixture.tenants.len() || users.len() != fixture.users.len() {
        return Err(CatalogError::Conflict("duplicate fixture identity"));
    }
    let memberships: HashSet<_> = fixture
        .memberships
        .iter()
        .map(|record| (record.tenant_id, record.user_id))
        .collect();
    if memberships.len() != fixture.memberships.len() {
        return Err(CatalogError::Conflict("duplicate fixture membership"));
    }
    for identity in &fixture.identities {
        if !users.contains(&identity.user_id)
            || !valid_principal_identity(&identity.issuer, &identity.subject)
        {
            return Err(CatalogError::InvalidInput("identity fixture"));
        }
    }
    for membership in &fixture.memberships {
        if !tenants.contains(&membership.tenant_id) || !users.contains(&membership.user_id) {
            return Err(CatalogError::InvalidInput("membership fixture"));
        }
    }
    let devices: HashSet<_> = fixture
        .devices
        .iter()
        .map(|record| (record.tenant_id, record.device_id))
        .collect();
    if devices.len() != fixture.devices.len() {
        return Err(CatalogError::Conflict("duplicate fixture device"));
    }
    for device in &fixture.devices {
        if !tenants.contains(&device.tenant_id)
            || !memberships.contains(&(device.tenant_id, device.owner_user_id))
        {
            return Err(CatalogError::InvalidInput("device fixture"));
        }
    }
    let mut fingerprints = HashSet::new();
    let mut credentials = HashSet::new();
    for credential in &fixture.credentials {
        if !devices.contains(&(credential.tenant_id, credential.device_id))
            || !valid_fingerprint(&credential.spki_fingerprint)
            || credential.expires_at <= credential.not_before
            || !fingerprints.insert(credential.spki_fingerprint.clone())
            || !credentials.insert((
                credential.tenant_id,
                credential.device_id,
                credential.credential_id,
            ))
        {
            return Err(CatalogError::InvalidInput("credential fixture"));
        }
    }
    let mut services = HashSet::new();
    for service in &fixture.services {
        if !devices.contains(&(service.tenant_id, service.device_id))
            || service.service_type.trim().is_empty()
            || !services.insert((service.tenant_id, service.device_id, service.service_id))
        {
            return Err(CatalogError::InvalidInput("service fixture"));
        }
    }
    let mut grants = HashSet::new();
    for grant in &fixture.grants {
        if !memberships.contains(&(grant.tenant_id, grant.principal_id))
            || !devices.contains(&(grant.tenant_id, grant.device_id))
            || !services.contains(&(grant.tenant_id, grant.device_id, grant.service_id))
            || !grants.insert((
                grant.tenant_id,
                grant.principal_id,
                grant.device_id,
                grant.service_id,
            ))
        {
            return Err(CatalogError::InvalidInput("grant fixture"));
        }
    }
    Ok(())
}

/// The one-shot seed script with the sub-script bodies it calls (M6-C35).
pub(super) fn seed_script() -> String {
    format!(
        "{LUA_DECIMAL_HELPERS}\n\
         local function seed_credential(KEYS, ARGV)\n{SCRIPT_SEED_CREDENTIAL}\nend\n\
         local function upsert_grant(KEYS, ARGV)\n{SCRIPT_UPSERT_GRANT_BODY}\nend\n\
         {SCRIPT_RESERVE_AND_WRITE_SEED}"
    )
}

/// Map the seed script's reply (M6-C35).  Only a completed rollback may be
/// reported as "nothing was written".
pub(super) fn seed_reply(reply: &[String]) -> Result<NamespaceReservation, CatalogError> {
    match reply {
        [status] if status == "ok" => Ok(NamespaceReservation::Reserved),
        [status] if status == "used" => Ok(NamespaceReservation::AlreadyReserved),
        [status] if status == "occupied" => Ok(NamespaceReservation::Occupied),
        [status] if status == "bound" => Ok(NamespaceReservation::ScanBound),
        [status, step, refusal] if status == "refused" => {
            Err(match (step.as_str(), refusal.as_str()) {
                ("credential", "conflict") => CatalogError::Conflict("duplicate SPKI fingerprint"),
                ("grant", "none") => CatalogError::InvalidInput("grant tenant relationship"),
                ("grant", "expired") => CatalogError::InvalidInput("grant expiry"),
                (_, "overflow") => CatalogError::RevisionOverflow,
                _ => CatalogError::Serialization("invalid Redis seed step reply".into()),
            })
        }
        // A Redis error part-way, already rolled back.  Its text is not
        // returned: it can name keys.
        [status] if status == "error" => Err(CatalogError::Conflict(SEED_WRITE_ROLLED_BACK)),
        // The rollback itself stopped at the scan bound or was refused: keys
        // this script wrote may remain.  The reservation was not set, so a
        // rerun is refused as occupied, never as provisioned.
        [status] if status == "rollback_bound" || status == "rollback_failed" => {
            Err(CatalogError::Conflict(SEED_ROLLBACK_INCOMPLETE))
        }
        _ => Err(CatalogError::Serialization(
            "invalid Redis fixture reservation reply".into(),
        )),
    }
}

/// The record rules of [`RedisCatalog::add_user`], applied before any Redis
/// call.  Public so an operator command's dry run applies exactly these rules
/// without contacting Redis (task row M6-C31).
pub fn validate_user_addition(
    user: &UserRecord,
    identity: &PrincipalIdentity,
    membership: &MembershipRecord,
) -> Result<(), CatalogError> {
    if identity.user_id != user.user_id
        || membership.user_id != user.user_id
        || !membership.active
        || !valid_principal_identity(&identity.issuer, &identity.subject)
    {
        return Err(CatalogError::InvalidInput("user addition"));
    }
    Ok(())
}

/// The record rules of [`RedisCatalog::add_device`], applied before any
/// Redis call (M6-C31).
pub fn validate_device_addition(
    device: &FixtureDevice,
    credential: &CredentialRecord,
) -> Result<(), CatalogError> {
    if credential.tenant_id != device.tenant_id
        || credential.device_id != device.device_id
        || !device.active
        || !credential.active
        || credential.revoked_at.is_some()
        || !valid_fingerprint(&credential.spki_fingerprint)
        || credential.expires_at <= credential.not_before
    {
        return Err(CatalogError::InvalidInput("device addition"));
    }
    Ok(())
}

pub(super) fn validate_credential_record(
    credential: &CredentialRecord,
) -> Result<(), CatalogError> {
    if credential.tenant_id.is_nil()
        || credential.device_id.is_nil()
        || credential.credential_id.is_nil()
        || !credential.active
        || credential.revoked_at.is_some()
        || !valid_fingerprint(&credential.spki_fingerprint)
        || credential.expires_at <= credential.not_before
    {
        return Err(CatalogError::InvalidInput("device key"));
    }
    Ok(())
}

/// Validate the caller-owned portion of same-device credential renewal before
/// contacting Redis.  Time-relative validity, predecessor scope, uniqueness,
/// and the overlap deadline are authoritative Redis checks because they must
/// use one server clock and one atomic transaction.
pub(super) fn validate_credential_rotation_input(
    owner_user_id: Uuid,
    previous_credential_id: Uuid,
    credential: &CredentialRecord,
) -> Result<(), CatalogError> {
    if owner_user_id.is_nil()
        || previous_credential_id.is_nil()
        || credential.tenant_id.is_nil()
        || credential.device_id.is_nil()
        || credential.credential_id.is_nil()
        || credential.credential_id == previous_credential_id
        || !credential.active
        || credential.revoked_at.is_some()
        || !valid_fingerprint(&credential.spki_fingerprint)
        || credential.expires_at <= credential.not_before
    {
        return Err(CatalogError::InvalidInput("credential rotation"));
    }
    Ok(())
}

/// The record rules of [`RedisCatalog::add_service`], applied before any
/// Redis call (M6-C31).
pub fn validate_service_addition(service: &ServiceSpec) -> Result<(), CatalogError> {
    if service.service_type.trim().is_empty() || !service.active {
        return Err(CatalogError::InvalidInput("service addition"));
    }
    Ok(())
}

/// Map a day-2 addition script's reply to its outcome.  Every refusal is
/// static text naming the record, never a Redis error string.
pub(super) fn day2_reply(reply: &[String]) -> Result<(), CatalogError> {
    match reply.first().map(String::as_str) {
        Some("ok") => Ok(()),
        Some("unprovisioned") => Err(CatalogError::Conflict(
            "namespace has not been provisioned; run provision-catalog first",
        )),
        Some("incarnation") => Err(CatalogError::Conflict(
            "active deployment incarnation or Redis authority run",
        )),
        Some("overflow") => Err(CatalogError::RevisionOverflow),
        Some("tenant") => Err(CatalogError::Conflict(
            "tenant does not exist or is inactive",
        )),
        Some("owner") => Err(CatalogError::Conflict(
            "owner is not an active member of the tenant",
        )),
        Some("device") => Err(CatalogError::Conflict(
            "device does not exist or is inactive",
        )),
        Some("tenant_exists") => Err(CatalogError::Conflict("tenant already exists")),
        Some("user_exists") => Err(CatalogError::Conflict("user already exists")),
        Some("identity_exists") => Err(CatalogError::Conflict(
            "the issuer subject is already bound to a user",
        )),
        Some("membership_exists") => Err(CatalogError::Conflict("membership already exists")),
        Some("device_exists") => Err(CatalogError::Conflict(
            "device already exists in the tenant (a revoked device id is not reused)",
        )),
        Some("fingerprint_exists") => Err(CatalogError::Conflict("duplicate SPKI fingerprint")),
        Some("credential_exists") => Err(CatalogError::Conflict("credential already exists")),
        Some("service_exists") => Err(CatalogError::Conflict("service already exists")),
        _ => Err(CatalogError::Serialization(
            "invalid Redis catalog change reply".into(),
        )),
    }
}

pub(super) fn credential_rotation_reply(reply: &[String]) -> Result<(), CatalogError> {
    match reply.first().map(String::as_str) {
        Some("ok") => Ok(()),
        Some("unprovisioned") => Err(CatalogError::Conflict(
            "namespace has not been provisioned; run provision-catalog first",
        )),
        Some("incarnation") => Err(CatalogError::Conflict(
            "active deployment incarnation or Redis authority run",
        )),
        Some("overflow") => Err(CatalogError::RevisionOverflow),
        Some("tenant") => Err(CatalogError::Conflict(
            "tenant does not exist or is inactive",
        )),
        Some("membership") => Err(CatalogError::Conflict(
            "owner is not an active member of the tenant",
        )),
        Some("device") => Err(CatalogError::Conflict(
            "device does not exist, is inactive, or has another owner",
        )),
        Some("predecessor") => Err(CatalogError::Conflict(
            "predecessor credential is not currently usable",
        )),
        Some("candidate") => Err(CatalogError::Conflict(
            "replacement credential is not currently valid",
        )),
        Some("credential_exists") => Err(CatalogError::Conflict(
            "replacement credential already exists",
        )),
        Some("fingerprint_exists") => Err(CatalogError::Conflict("duplicate SPKI fingerprint")),
        Some("sibling") => Err(CatalogError::Conflict(
            "device already has a credential overlap in progress",
        )),
        Some("expiry") => Err(CatalogError::Conflict(
            "replacement credential does not extend predecessor validity",
        )),
        Some("overlap") => Err(CatalogError::Conflict(
            "credential overlap deadline is outside the bounded window",
        )),
        Some("bound") => Err(CatalogError::Conflict("credential index lookup bound")),
        Some("clock") => Err(CatalogError::Conflict("Redis authority clock")),
        Some("corrupt") => Err(CatalogError::Conflict(
            "credential catalog state is corrupt",
        )),
        _ => Err(CatalogError::Serialization(
            "invalid Redis credential rotation reply".into(),
        )),
    }
}
