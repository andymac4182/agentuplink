//! Redis-backed fenced leases and bounded singleflight results.
//!
//! Each mutation is one Lua script on the caller-supplied shared transport or
//! managed `redis_transport::Owner`.
//! The transport does not replay a write after an ambiguous reply; callers receive
//! `OperationCertainty::Unknown` and can reconcile with the read methods.
//! Eligible scripts reserve top-level `NOSCRIPT` for Redis itself when
//! [`RedisBackend::with_prepared_scripts`] is enabled.

use crate::{
    AcquireOutcome, BackendError, BackendErrorKind, BackendFuture, BackendOperation,
    HolderAdvertisement, Lease, LeaseBackend, LeaseKey, LeaseToken, MAX_NAME_BYTES,
    MAX_NAMESPACE_BYTES, MAX_TTL, MAX_VALUE_BYTES, MIN_TTL, MutationOutcome, OperationCertainty,
    PublishedOutcome, PublishedValue,
};
use bytes::Bytes;
use redis_transport::{Error as RedisError, Owner, PreparedScript, Request, Sent, Shared, Value};
use std::{sync::LazyLock, time::Duration};
use tokio::time::Instant;
use uuid::Uuid;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

const PREFIX: &[u8] = b"mesh-coordination\x01";
const OWNER_KEY: u8 = b'O';
const GENERATION_KEY: u8 = b'G';
const RESULT_KEY: u8 = b'R';
const MAX_TTL_MS: u64 = MAX_TTL.as_millis() as u64;
const MAX_RECORD_BYTES: usize = MAX_VALUE_BYTES + 64;
type PhysicalKeys = (Vec<u8>, Vec<u8>, Vec<u8>);

macro_rules! guarded_script {
    ($body:literal) => {
        concat!(
            r#"local function check_owner()
if redis.call('EXISTS',KEYS[1])==0 then return 'NOT_OWNER' end
if redis.call('STRLEN',KEYS[1])>64 then return 'CORRUPT' end
local ttl=redis.call('PTTL',KEYS[1])
if ttl==0 then return 'NOT_OWNER' end
if ttl<0 or ttl>30000 then return 'CORRUPT' end
local current=redis.call('GET',KEYS[1])
if current~=ARGV[1] then return 'NOT_OWNER' end
if redis.call('EXISTS',KEYS[2])==0 or redis.call('STRLEN',KEYS[2])>19 then return 'CORRUPT' end
if redis.call('PTTL',KEYS[2])~=-1 then return 'CORRUPT' end
local generation=redis.call('GET',KEYS[2])
if #generation==0 or string.match(generation,'^[1-9]%d*$')==nil or #generation>19 then return 'CORRUPT' end
if #generation==19 and generation>'9223372036854775807' then return 'CORRUPT' end
local requested=ARGV[2]
if #requested==0 or string.match(requested,'^[1-9]%d*$')==nil or #requested>19 then return 'CORRUPT' end
if #requested==19 and requested>'9223372036854775807' then return 'CORRUPT' end
if #generation<#requested or (#generation==#requested and generation<requested) then return 'NOT_OWNER' end
return 'OK'
end
local owner_status=check_owner()
if owner_status~='OK' then return owner_status end
"#,
            $body
        )
        .as_bytes()
    };
}

const ACQUIRE: &[u8] = br#"if redis.call('EXISTS',KEYS[1])==1 then
  if redis.call('STRLEN',KEYS[1])>64 then return {'CORRUPT'} end
  local ttl=redis.call('PTTL',KEYS[1])
  if ttl<0 or ttl>30000 then return {'CORRUPT'} end
  local current=redis.call('GET',KEYS[1])
  if redis.call('EXISTS',KEYS[2])==0 or redis.call('STRLEN',KEYS[2])>19 then return {'CORRUPT'} end
  if redis.call('PTTL',KEYS[2])~=-1 then return {'CORRUPT'} end
  local generation=redis.call('GET',KEYS[2])
  if #generation==0 or string.match(generation,'^[1-9]%d*$')==nil or #generation>19 then return {'CORRUPT'} end
  if #generation==19 and generation>'9223372036854775807' then return {'CORRUPT'} end
  local holder_generation=string.match(current,'^[0-9a-f%-]+:([1-9]%d*)$')
  if not holder_generation or #holder_generation>19 then return {'CORRUPT'} end
  if #holder_generation==19 and holder_generation>'9223372036854775807' then return {'CORRUPT'} end
  if #generation<#holder_generation or (#generation==#holder_generation and generation<holder_generation) then return {'CORRUPT'} end
  return {'BUSY',current,ttl}
end
if redis.call('EXISTS',KEYS[2])==1 then
  if redis.call('STRLEN',KEYS[2])>19 then return {'CORRUPT'} end
  if redis.call('PTTL',KEYS[2])~=-1 then return {'CORRUPT'} end
  local prior=redis.call('GET',KEYS[2])
  if #prior==0 or #prior>19 or string.match(prior,'^%d+$')==nil then return {'CORRUPT'} end
  if #prior>1 and string.sub(prior,1,1)=='0' then return {'CORRUPT'} end
  if #prior==19 and prior>='9223372036854775808' then return {'CORRUPT'} end
  if prior=='9223372036854775807' then return {'EXHAUSTED'} end
end
redis.call('INCR',KEYS[2])
local next=redis.call('GET',KEYS[2])
local result=redis.call('SET',KEYS[1],ARGV[1]..':'..next,'PX',ARGV[2],'NX')
if not result then return {'CORRUPT'} end
return {'ACQUIRED',next}"#;

const HOLDER: &[u8] = br#"if redis.call('EXISTS',KEYS[1])==0 then return false end
if redis.call('STRLEN',KEYS[1])>64 then return {'CORRUPT'} end
local ttl=redis.call('PTTL',KEYS[1])
if ttl==0 then return false end
if ttl<0 or ttl>30000 then return {'CORRUPT'} end
local current=redis.call('GET',KEYS[1])
if redis.call('EXISTS',KEYS[2])==0 or redis.call('STRLEN',KEYS[2])>19 then return {'CORRUPT'} end
if redis.call('PTTL',KEYS[2])~=-1 then return {'CORRUPT'} end
local generation=redis.call('GET',KEYS[2])
if #generation==0 or string.match(generation,'^[1-9]%d*$')==nil or #generation>19 then return {'CORRUPT'} end
if #generation==19 and generation>'9223372036854775807' then return {'CORRUPT'} end
local holder_generation=string.match(current,'^[0-9a-f%-]+:([1-9]%d*)$')
if not holder_generation or #holder_generation>19 then return {'CORRUPT'} end
if #holder_generation==19 and holder_generation>'9223372036854775807' then return {'CORRUPT'} end
if #generation<#holder_generation or (#generation==#holder_generation and generation<holder_generation) then return {'CORRUPT'} end
return {current,ttl}"#;

const RENEW: &[u8] = guarded_script!(
    r#"redis.call('PEXPIRE',KEYS[1],ARGV[3])
return 'APPLIED'"#
);

const PUBLISH: &[u8] = guarded_script!(
    r#"redis.call('SET',KEYS[3],ARGV[1]..':'..ARGV[3]..':'..ARGV[4],'PX',ARGV[5])
return 'APPLIED'"#
);

const RELEASE: &[u8] = guarded_script!(
    r#"redis.call('DEL',KEYS[1])
return 'APPLIED'"#
);

const COMPLETE: &[u8] = guarded_script!(
    r#"redis.call('SET',KEYS[3],ARGV[1]..':'..ARGV[3]..':'..ARGV[4],'PX',ARGV[5])
redis.call('DEL',KEYS[1])
return 'APPLIED'"#
);

const READ_PUBLISHED: &[u8] = br#"if redis.call('EXISTS',KEYS[1])==0 then return false end
if redis.call('STRLEN',KEYS[1])>65599 then return -1 end
local ttl=redis.call('PTTL',KEYS[1])
if ttl==0 then return false end
if ttl<0 or ttl>30000 then return -1 end
local value=redis.call('GET',KEYS[1])
return {value,ttl}"#;

fn prepare_static_script(source: &'static [u8]) -> PreparedScript {
    PreparedScript::new(
        std::str::from_utf8(source).expect("static Redis script source is valid UTF-8"),
    )
}

static ACQUIRE_PREPARED: LazyLock<PreparedScript> =
    LazyLock::new(|| prepare_static_script(ACQUIRE));
static HOLDER_PREPARED: LazyLock<PreparedScript> = LazyLock::new(|| prepare_static_script(HOLDER));
static RENEW_PREPARED: LazyLock<PreparedScript> = LazyLock::new(|| prepare_static_script(RENEW));
static PUBLISH_PREPARED: LazyLock<PreparedScript> =
    LazyLock::new(|| prepare_static_script(PUBLISH));
static RELEASE_PREPARED: LazyLock<PreparedScript> =
    LazyLock::new(|| prepare_static_script(RELEASE));
static COMPLETE_PREPARED: LazyLock<PreparedScript> =
    LazyLock::new(|| prepare_static_script(COMPLETE));
static READ_PUBLISHED_PREPARED: LazyLock<PreparedScript> =
    LazyLock::new(|| prepare_static_script(READ_PUBLISHED));

/// A cloneable Redis backend over caller-selected Redis transport.
#[derive(Clone)]
pub struct RedisBackend {
    connection: RedisConnection,
    timeout: Duration,
    prepared_scripts: bool,
}

#[derive(Clone)]
enum RedisConnection {
    Shared(Shared),
    Managed(Owner),
}

impl RedisBackend {
    /// Build a backend over an established RESP2 shared transport.
    pub fn new(shared: Shared) -> Self {
        Self {
            connection: RedisConnection::Shared(shared),
            timeout: DEFAULT_TIMEOUT,
            prepared_scripts: false,
        }
    }

    /// Build a backend over the managed Redis owner.
    ///
    /// The owner's factory runs the caller's `Verify` check on every new
    /// connection. Pin the expected Redis authority in that check if a
    /// reconnect must remain on the same authority. Backend scripts are sent
    /// with the owner's no-replay policy; a mutation with an uncertain result
    /// remains uncertain for the caller to reconcile.
    pub fn with_managed_owner(owner: Owner) -> Self {
        Self {
            connection: RedisConnection::Managed(owner),
            timeout: DEFAULT_TIMEOUT,
            prepared_scripts: false,
        }
    }

    /// Opt into `EVALSHA` with a single top-level `NOSCRIPT` fallback to `EVAL`
    /// on the same connection within the original deadline.
    #[must_use]
    pub fn with_prepared_scripts(mut self) -> Self {
        self.prepared_scripts = true;
        self
    }

    /// Override the per-operation deadline budget.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn keys(key: &LeaseKey) -> Result<PhysicalKeys, BackendError> {
        let namespace = key.namespace().as_bytes();
        let name = key.name().as_bytes();
        let max_name = if key.is_internal() {
            704
        } else {
            MAX_NAME_BYTES
        };
        if namespace.is_empty()
            || namespace.len() > MAX_NAMESPACE_BYTES
            || name.is_empty()
            || name.len() > max_name
        {
            return Err(error(
                BackendOperation::Acquire,
                OperationCertainty::NotApplied,
                BackendErrorKind::InvalidKey,
            ));
        }
        let mut base = Vec::with_capacity(PREFIX.len() + 1 + 4 + namespace.len() + name.len());
        base.extend_from_slice(PREFIX);
        base.extend_from_slice(&(namespace.len() as u16).to_be_bytes());
        base.extend_from_slice(&(name.len() as u16).to_be_bytes());
        base.extend_from_slice(namespace);
        base.extend_from_slice(name);
        let mut owner = base.clone();
        owner.push(OWNER_KEY);
        let mut generation = Vec::with_capacity(PREFIX.len() + 1 + 2 + namespace.len());
        generation.extend_from_slice(PREFIX);
        generation.push(GENERATION_KEY);
        generation.extend_from_slice(&(namespace.len() as u16).to_be_bytes());
        generation.extend_from_slice(namespace);
        let mut result = base;
        result.push(RESULT_KEY);
        Ok((owner, generation, result))
    }

    async fn eval<T>(
        &self,
        operation: BackendOperation,
        prepared: &'static LazyLock<PreparedScript>,
        keys: &[&[u8]],
        args: &[&[u8]],
        write: bool,
        project: impl FnOnce(Value<'_>) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let Some(deadline) = Instant::now().checked_add(self.timeout) else {
            return Err(error(
                operation,
                OperationCertainty::NotApplied,
                BackendErrorKind::Capacity,
            ));
        };
        let reply = if self.prepared_scripts {
            match &self.connection {
                RedisConnection::Shared(shared) => {
                    shared.prepared_script(prepared, keys, args, deadline).await
                }
                RedisConnection::Managed(owner) => {
                    owner.prepared_script(prepared, keys, args, deadline).await
                }
            }
        } else {
            let key_count: &'static [u8] = match keys.len() {
                1 => b"1",
                2 => b"2",
                3 => b"3",
                _ => {
                    return Err(error(
                        operation,
                        OperationCertainty::NotApplied,
                        BackendErrorKind::Capacity,
                    ));
                }
            };
            let request = Request::new("EVAL")
                .arg(prepared.source().as_bytes())
                .arg(key_count)
                .args(keys)
                .args(args);
            match &self.connection {
                RedisConnection::Shared(shared) => shared.run(request, deadline).await,
                RedisConnection::Managed(owner) => owner.run(request, deadline).await,
            }
        };
        match reply {
            Ok(reply) => project(reply.value()),
            Err(cause) => Err(redis_error(operation, &cause, write)),
        }
    }
}

impl LeaseBackend for RedisBackend {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        Box::pin(async move {
            let ttl = ttl_arg(BackendOperation::Acquire, ttl)?;
            let (owner, generation, _) = Self::keys(key).map_err(|mut err| {
                err.operation = BackendOperation::Acquire;
                err
            })?;
            let token_string = token.as_uuid().to_string();
            let started = Instant::now();
            self.eval(
                BackendOperation::Acquire,
                &ACQUIRE_PREPARED,
                &[&owner, &generation],
                &[token_string.as_bytes(), ttl.as_slice()],
                true,
                |frame| match frame {
                    Value::Array(mut items) => match bulk(items.next()) {
                        Some(b"ACQUIRED") => {
                            let Some(generation) = bulk(items.next()).and_then(parse_generation)
                            else {
                                return Err(unknown_corrupt(BackendOperation::Acquire));
                            };
                            if items.next().is_some() {
                                return Err(corrupt(BackendOperation::Acquire));
                            }
                            Ok(AcquireOutcome::Acquired(Lease {
                                key: key.clone(),
                                token,
                                generation,
                            }))
                        }
                        Some(b"BUSY") => {
                            let Some(owner) = bulk(items.next()) else {
                                return Err(corrupt(BackendOperation::Acquire));
                            };
                            let Some(ttl) = integer(items.next()) else {
                                return Err(corrupt(BackendOperation::Acquire));
                            };
                            if items.next().is_some() {
                                return Err(corrupt(BackendOperation::Acquire));
                            }
                            let (token, generation) = parse_owner(owner)
                                .ok_or_else(|| corrupt(BackendOperation::Acquire))?;
                            check_owner_ttl(BackendOperation::Acquire, ttl)?;
                            Ok(AcquireOutcome::Busy(HolderAdvertisement {
                                token,
                                generation,
                                expires_in: remaining(started, ttl),
                            }))
                        }
                        Some(b"EXHAUSTED") if items.next().is_none() => Err(error(
                            BackendOperation::Acquire,
                            OperationCertainty::NotApplied,
                            BackendErrorKind::GenerationExhausted,
                        )),
                        Some(b"CORRUPT") if items.next().is_none() => {
                            Err(corrupt(BackendOperation::Acquire))
                        }
                        _ => Err(unknown_corrupt(BackendOperation::Acquire)),
                    },
                    _ => Err(unknown_corrupt(BackendOperation::Acquire)),
                },
            )
            .await
        })
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        Box::pin(async move {
            let ttl = ttl_arg(BackendOperation::Renew, ttl)?;
            let (owner, generation, _) = Self::keys(&lease.key).map_err(|mut err| {
                err.operation = BackendOperation::Renew;
                err
            })?;
            let current = owner_value(lease);
            let generation_arg = lease.generation.to_string();
            self.eval(
                BackendOperation::Renew,
                &RENEW_PREPARED,
                &[&owner, &generation],
                &[
                    current.as_bytes(),
                    generation_arg.as_bytes(),
                    ttl.as_slice(),
                ],
                true,
                |frame| mutation(frame, BackendOperation::Renew),
            )
            .await
        })
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        Box::pin(async move {
            let ttl = ttl_arg(BackendOperation::Publish, ttl)?;
            let (owner, generation, result) = Self::keys(&lease.key).map_err(|mut err| {
                err.operation = BackendOperation::Publish;
                err
            })?;
            let current = owner_value(lease);
            let generation_arg = lease.generation.to_string();
            let (kind, value) = outcome_parts(outcome);
            if value.len() > MAX_VALUE_BYTES {
                return Err(error(
                    BackendOperation::Publish,
                    OperationCertainty::NotApplied,
                    BackendErrorKind::OversizedValue,
                ));
            }
            self.eval(
                BackendOperation::Publish,
                &PUBLISH_PREPARED,
                &[&owner, &generation, &result],
                &[
                    current.as_bytes(),
                    generation_arg.as_bytes(),
                    kind,
                    value.as_ref(),
                    ttl.as_slice(),
                ],
                true,
                |frame| mutation(frame, BackendOperation::Publish),
            )
            .await
        })
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        Box::pin(async move {
            let (owner, generation, _) = Self::keys(key).map_err(|mut err| {
                err.operation = BackendOperation::ReadHolder;
                err
            })?;
            let started = Instant::now();
            self.eval(
                BackendOperation::ReadHolder,
                &HOLDER_PREPARED,
                &[&owner, &generation],
                &[],
                false,
                |frame| match frame {
                    Value::Null => Ok(None),
                    Value::Array(mut items) => {
                        let Some(record) = bulk(items.next()) else {
                            return Err(corrupt(BackendOperation::ReadHolder));
                        };
                        let Some(ttl) = integer(items.next()) else {
                            return Err(corrupt(BackendOperation::ReadHolder));
                        };
                        if items.next().is_some() {
                            return Err(corrupt(BackendOperation::ReadHolder));
                        }
                        let (token, generation) = parse_owner(record)
                            .ok_or_else(|| corrupt(BackendOperation::ReadHolder))?;
                        check_owner_ttl(BackendOperation::ReadHolder, ttl)?;
                        Ok(Some(HolderAdvertisement {
                            token,
                            generation,
                            expires_in: remaining(started, ttl),
                        }))
                    }
                    _ => Err(corrupt(BackendOperation::ReadHolder)),
                },
            )
            .await
        })
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        Box::pin(async move {
            let (_, _, result) = Self::keys(key).map_err(|mut err| {
                err.operation = BackendOperation::ReadPublished;
                err
            })?;
            let started = Instant::now();
            self.eval(
                BackendOperation::ReadPublished,
                &READ_PUBLISHED_PREPARED,
                &[&result],
                &[],
                false,
                |frame| match frame {
                    Value::Null => Ok(None),
                    Value::Integer(-1) => Err(corrupt(BackendOperation::ReadPublished)),
                    Value::Array(mut items) => {
                        let Some(record) = bulk(items.next()) else {
                            return Err(corrupt(BackendOperation::ReadPublished));
                        };
                        let Some(ttl) = integer(items.next()) else {
                            return Err(corrupt(BackendOperation::ReadPublished));
                        };
                        if items.next().is_some() || ttl <= 0 || ttl as u64 > MAX_TTL_MS {
                            return Err(corrupt(BackendOperation::ReadPublished));
                        }
                        let Some((token, generation, outcome)) = parse_published(record) else {
                            return Err(corrupt(BackendOperation::ReadPublished));
                        };
                        Ok(Some(PublishedValue {
                            token,
                            generation,
                            outcome,
                            expires_in: remaining(started, ttl),
                        }))
                    }
                    _ => Err(corrupt(BackendOperation::ReadPublished)),
                },
            )
            .await
        })
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        Box::pin(async move {
            let (owner, generation, _) = Self::keys(&lease.key).map_err(|mut err| {
                err.operation = BackendOperation::Release;
                err
            })?;
            let current = owner_value(lease);
            let generation_arg = lease.generation.to_string();
            self.eval(
                BackendOperation::Release,
                &RELEASE_PREPARED,
                &[&owner, &generation],
                &[current.as_bytes(), generation_arg.as_bytes()],
                true,
                |frame| mutation(frame, BackendOperation::Release),
            )
            .await
        })
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        Box::pin(async move {
            let ttl = ttl_arg(BackendOperation::Complete, ttl)?;
            let (owner, generation, result) = Self::keys(&lease.key).map_err(|mut err| {
                err.operation = BackendOperation::Complete;
                err
            })?;
            let current = owner_value(lease);
            let generation_arg = lease.generation.to_string();
            let (kind, value) = outcome_parts(outcome);
            if value.len() > MAX_VALUE_BYTES {
                return Err(error(
                    BackendOperation::Complete,
                    OperationCertainty::NotApplied,
                    BackendErrorKind::OversizedValue,
                ));
            }
            self.eval(
                BackendOperation::Complete,
                &COMPLETE_PREPARED,
                &[&owner, &generation, &result],
                &[
                    current.as_bytes(),
                    generation_arg.as_bytes(),
                    kind,
                    value.as_ref(),
                    ttl.as_slice(),
                ],
                true,
                |frame| mutation(frame, BackendOperation::Complete),
            )
            .await
        })
    }
}

fn ttl_arg(operation: BackendOperation, ttl: Duration) -> Result<Vec<u8>, BackendError> {
    let millis = ttl.as_millis();
    if ttl < MIN_TTL || ttl > MAX_TTL || !(1..=u128::from(MAX_TTL_MS)).contains(&millis) {
        return Err(error(
            operation,
            OperationCertainty::NotApplied,
            BackendErrorKind::InvalidTtl,
        ));
    }
    Ok((millis as u64).to_string().into_bytes())
}

fn owner_value(lease: &Lease) -> String {
    format!("{}:{}", lease.token.as_uuid(), lease.generation)
}

fn outcome_parts(outcome: PublishedOutcome) -> (&'static [u8], Bytes) {
    match outcome {
        PublishedOutcome::Success(value) => (b"S", value),
        PublishedOutcome::Failure(value) => (b"F", value),
    }
}

fn mutation(
    frame: Value<'_>,
    operation: BackendOperation,
) -> Result<MutationOutcome, BackendError> {
    match frame {
        Value::Status(b"APPLIED") | Value::Bulk(b"APPLIED") => Ok(MutationOutcome::Applied),
        Value::Status(b"NOT_OWNER") | Value::Bulk(b"NOT_OWNER") => Ok(MutationOutcome::NotOwner),
        Value::Status(b"CORRUPT") | Value::Bulk(b"CORRUPT") => Err(corrupt(operation)),
        _ => Err(unknown_corrupt(operation)),
    }
}

fn bulk(frame: Option<Value<'_>>) -> Option<&[u8]> {
    match frame? {
        Value::Bulk(value) | Value::Status(value) => Some(value),
        _ => None,
    }
}

fn integer(frame: Option<Value<'_>>) -> Option<i64> {
    match frame? {
        Value::Integer(value) => Some(value),
        _ => None,
    }
}

fn parse_generation(bytes: &[u8]) -> Option<u64> {
    let generation = std::str::from_utf8(bytes).ok()?.parse::<u64>().ok()?;
    (generation > 0 && generation <= i64::MAX as u64).then_some(generation)
}

fn parse_owner(value: &[u8]) -> Option<(LeaseToken, u64)> {
    let separator = value.iter().position(|byte| *byte == b':')?;
    let token = &value[..separator];
    let generation = &value[separator + 1..];
    let token_text = std::str::from_utf8(token).ok()?;
    let uuid = Uuid::parse_str(token_text).ok()?;
    if uuid.to_string().as_bytes() != token {
        return None;
    }
    Some((LeaseToken::from_uuid(uuid), parse_generation(generation)?))
}

fn parse_published(value: &[u8]) -> Option<(LeaseToken, u64, PublishedOutcome)> {
    if value.len() > MAX_RECORD_BYTES {
        return None;
    }
    let first = value.iter().position(|byte| *byte == b':')?;
    let second_rel = value[first + 1..].iter().position(|byte| *byte == b':')?;
    let second = first + 1 + second_rel;
    let third_rel = value[second + 1..].iter().position(|byte| *byte == b':')?;
    let third = second + 1 + third_rel;
    let (token, generation) = parse_owner(&value[..second])?;
    let payload = Bytes::copy_from_slice(&value[third + 1..]);
    if payload.len() > MAX_VALUE_BYTES {
        return None;
    }
    let outcome = match &value[second + 1..third] {
        b"S" => PublishedOutcome::Success(payload),
        b"F" => PublishedOutcome::Failure(payload),
        _ => return None,
    };
    Some((token, generation, outcome))
}

fn check_owner_ttl(operation: BackendOperation, ttl: i64) -> Result<(), BackendError> {
    if ttl < 0 || ttl as u64 > MAX_TTL_MS {
        return Err(corrupt(operation));
    }
    Ok(())
}

fn remaining(started: Instant, ttl: i64) -> Duration {
    let expiry = started + Duration::from_millis(ttl as u64);
    expiry.saturating_duration_since(Instant::now())
}

fn corrupt(operation: BackendOperation) -> BackendError {
    error(
        operation,
        OperationCertainty::NotApplied,
        BackendErrorKind::CorruptRecord,
    )
}

fn unknown_corrupt(operation: BackendOperation) -> BackendError {
    error(
        operation,
        OperationCertainty::Unknown,
        BackendErrorKind::CorruptRecord,
    )
}

fn error(
    operation: BackendOperation,
    certainty: OperationCertainty,
    kind: BackendErrorKind,
) -> BackendError {
    BackendError::new(operation, certainty, kind)
}

fn redis_error(operation: BackendOperation, cause: &RedisError, write: bool) -> BackendError {
    let certainty = if write && cause.sent() != Sent::No {
        OperationCertainty::Unknown
    } else {
        OperationCertainty::NotApplied
    };
    error(operation, certainty, BackendErrorKind::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use redis_transport::{
        ConnectConfig, Dial, Error as TransportError, Factory, Fresh, Login, OwnerConfig,
        SharedConfig, Verify, share_verified,
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
    use tokio::task::JoinSet;

    #[test]
    fn prepared_static_scripts_preserve_original_source_bytes() {
        let scripts = [
            (ACQUIRE, &*ACQUIRE_PREPARED),
            (HOLDER, &*HOLDER_PREPARED),
            (RENEW, &*RENEW_PREPARED),
            (PUBLISH, &*PUBLISH_PREPARED),
            (RELEASE, &*RELEASE_PREPARED),
            (COMPLETE, &*COMPLETE_PREPARED),
            (READ_PUBLISHED, &*READ_PUBLISHED_PREPARED),
        ];

        for (source, prepared) in scripts {
            assert_eq!(prepared.source().as_bytes(), source);
        }
    }

    async fn read_command(peer: &mut DuplexStream) -> Vec<Vec<u8>> {
        let mut head = [0u8; 1];
        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], b'*');
        let mut line = Vec::new();
        loop {
            let mut b = [0u8; 1];
            peer.read_exact(&mut b).await.unwrap();
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        let count: usize = std::str::from_utf8(&line[..line.len() - 2])
            .unwrap()
            .parse()
            .unwrap();
        let mut words = Vec::with_capacity(count);
        for _ in 0..count {
            let mut marker = [0u8; 1];
            peer.read_exact(&mut marker).await.unwrap();
            assert_eq!(marker[0], b'$');
            let mut len_line = Vec::new();
            loop {
                let mut b = [0u8; 1];
                peer.read_exact(&mut b).await.unwrap();
                len_line.push(b[0]);
                if len_line.ends_with(b"\r\n") {
                    break;
                }
            }
            let len: usize = std::str::from_utf8(&len_line[..len_line.len() - 2])
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0u8; len + 2];
            peer.read_exact(&mut body).await.unwrap();
            body.truncate(len);
            words.push(body);
        }
        words
    }

    struct DuplexDialer {
        peers: UnboundedSender<DuplexStream>,
    }

    impl Dial for DuplexDialer {
        type Stream = DuplexStream;

        async fn dial(&self, deadline: Instant) -> Result<Self::Stream, TransportError> {
            if deadline <= Instant::now() {
                return Err(TransportError::refused("test dial deadline elapsed"));
            }
            let (ours, theirs) = duplex(64 * 1024);
            self.peers
                .send(theirs)
                .map_err(|_| TransportError::refused("test peer receiver closed"))?;
            Ok(ours)
        }
    }

    struct PinnedRedisAuthority {
        expected: &'static [u8],
    }

    impl Verify for PinnedRedisAuthority {
        type Identity = ();

        async fn verify(
            &self,
            connection: &mut Fresh<'_>,
        ) -> Result<Self::Identity, TransportError> {
            let reply = connection
                .run(Request::new("GET").arg("authority-id"))
                .await?;
            match reply.value() {
                Value::Bulk(identity) if identity == self.expected => Ok(()),
                _ => Err(TransportError::refused("Redis authority continuity failed")),
            }
        }
    }

    fn managed_owner(expected: &'static [u8]) -> (Owner, UnboundedReceiver<DuplexStream>) {
        let (sender, peers) = unbounded_channel();
        let factory = Arc::new(Factory::new(
            DuplexDialer { peers: sender },
            Login::default(),
            PinnedRedisAuthority { expected },
            ConnectConfig::default(),
        ));
        let owner = Owner::new(
            factory,
            OwnerConfig {
                backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(5),
                ..OwnerConfig::default()
            },
        );
        (owner, peers)
    }

    async fn write_bulk(peer: &mut DuplexStream, value: &[u8]) {
        let mut response = format!("${}\r\n", value.len()).into_bytes();
        response.extend_from_slice(value);
        response.extend_from_slice(b"\r\n");
        peer.write_all(&response).await.unwrap();
    }

    #[tokio::test]
    async fn default_backend_sends_eval() {
        let (ours, mut peer) = duplex(64 * 1024);
        let shared = share_verified(ours, SharedConfig::default());
        let backend = RedisBackend::new(shared);
        let key = LeaseKey::new("ns", "k").unwrap();
        let task = tokio::spawn(async move { backend.holder_advertisement(&key).await });
        let cmd = read_command(&mut peer).await;
        assert_eq!(cmd[0], b"EVAL");
        peer.write_all(b"$-1\r\n").await.unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
    }

    #[tokio::test]
    async fn prepared_scripts_send_evalsha_then_fallback_once_on_noscript() {
        let (ours, mut peer) = duplex(64 * 1024);
        let shared = share_verified(ours, SharedConfig::default());
        let backend = RedisBackend::new(shared).with_prepared_scripts();
        let key = LeaseKey::new("ns", "k").unwrap();
        let task = tokio::spawn(async move { backend.holder_advertisement(&key).await });
        let first = read_command(&mut peer).await;
        assert_eq!(first[0], b"EVALSHA");
        peer.write_all(b"-NOSCRIPT not cached\r\n").await.unwrap();
        let second = read_command(&mut peer).await;
        assert_eq!(second[0], b"EVAL");
        assert_eq!(second[1], HOLDER);
        peer.write_all(b"$-1\r\n").await.unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
    }

    #[tokio::test]
    async fn prepared_scripts_do_not_fallback_on_other_error_or_lost_reply() {
        let (ours, mut peer) = duplex(64 * 1024);
        let shared = share_verified(ours, SharedConfig::default());
        let backend = RedisBackend::new(shared.clone()).with_prepared_scripts();
        let key = LeaseKey::new("ns", "k").unwrap();
        let task = tokio::spawn(async move {
            backend
                .acquire(&key, LeaseToken::new(), Duration::from_secs(5))
                .await
        });
        assert_eq!(read_command(&mut peer).await[0], b"EVALSHA");
        peer.write_all(b"-NOPERM denied\r\n").await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.certainty, OperationCertainty::Unknown);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), peer.read_u8())
                .await
                .is_err()
        );
        drop(shared);

        let (ours, mut peer) = duplex(64 * 1024);
        let shared = share_verified(ours, SharedConfig::default());
        let backend = RedisBackend::new(shared).with_prepared_scripts();
        let key = LeaseKey::new("ns", "k").unwrap();
        let task = tokio::spawn(async move {
            backend
                .acquire(&key, LeaseToken::new(), Duration::from_secs(5))
                .await
        });
        assert_eq!(read_command(&mut peer).await[0], b"EVALSHA");
        drop(peer);
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.certainty, OperationCertainty::Unknown);
    }

    #[tokio::test(start_paused = true)]
    async fn managed_owner_rechecks_authority_before_reconnect_mutations() {
        let (owner, mut peers) = managed_owner(b"approved-primary");
        let backend = RedisBackend::with_managed_owner(owner.clone());
        let key = LeaseKey::new("ns", "k").unwrap();
        let acquiring = {
            let backend = backend.clone();
            let key = key.clone();
            tokio::spawn(async move {
                backend
                    .acquire(&key, LeaseToken::new(), Duration::from_secs(5))
                    .await
            })
        };

        let mut first = peers.recv().await.unwrap();
        assert_eq!(read_command(&mut first).await[0], b"GET");
        write_bulk(&mut first, b"approved-primary").await;
        assert_eq!(read_command(&mut first).await[0], b"EVAL");
        first
            .write_all(b"*2\r\n$8\r\nACQUIRED\r\n$1\r\n1\r\n")
            .await
            .unwrap();
        let lease = match acquiring.await.unwrap().unwrap() {
            AcquireOutcome::Acquired(lease) => lease,
            AcquireOutcome::Busy(_) => panic!("the isolated fake authority must be empty"),
        };

        drop(first);
        let backend = backend.with_timeout(Duration::from_millis(10));
        let mut release = tokio::spawn(async move { backend.release(&lease).await });
        let mut rejected = 0;
        let error = loop {
            tokio::select! {
                result = &mut release => break result.unwrap().unwrap_err(),
                replacement = peers.recv() => {
                    let mut replacement = replacement.expect("managed dialer still owns its receiver");
                    let authority = read_command(&mut replacement).await;
                    assert_eq!(authority, [b"GET".to_vec(), b"authority-id".to_vec()]);
                    write_bulk(&mut replacement, b"different-primary").await;
                    let mut extra = [0; 1];
                    let read = tokio::time::timeout(
                        Duration::from_millis(1),
                        replacement.read(&mut extra),
                    )
                    .await
                    .expect("an unapproved Redis connection stayed open")
                    .unwrap();
                    assert_eq!(read, 0, "unapproved reconnect received a Redis mutation");
                    rejected += 1;
                }
            }
        };
        assert!(rejected > 0, "the test must observe the rejected reconnect");
        assert_eq!(owner.stats().connections, 1);
        assert_eq!(error.operation, BackendOperation::Release);
        assert_eq!(error.certainty, OperationCertainty::NotApplied);
        owner
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[test]
    fn generation_counters_remain_isolated_by_namespace() {
        let first = LeaseKey::new("tenant-a", "same-object").unwrap();
        let first_other_object = LeaseKey::new("tenant-a", "other-object").unwrap();
        let other_namespace = LeaseKey::new("tenant-b", "same-object").unwrap();
        let (first_owner, first_generation, first_result) = RedisBackend::keys(&first).unwrap();
        let (other_owner, other_generation, other_result) =
            RedisBackend::keys(&other_namespace).unwrap();
        let (same_namespace_owner, same_namespace_generation, same_namespace_result) =
            RedisBackend::keys(&first_other_object).unwrap();

        assert_ne!(first_owner, other_owner);
        assert_ne!(first_generation, other_generation);
        assert_ne!(first_result, other_result);
        assert_ne!(first_owner, same_namespace_owner);
        assert_ne!(first_result, same_namespace_result);
        assert_eq!(first_generation, same_namespace_generation);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn managed_owner_keeps_one_winner_for_one_hundred_acquire_callers() {
        let (owner, mut peers) = managed_owner(b"approved-primary");
        let backend = RedisBackend::with_managed_owner(owner.clone());
        let key = LeaseKey::new("tenant-a", "singleflight").unwrap();
        let mut callers = JoinSet::new();
        for _ in 0..100 {
            let backend = backend.clone();
            let key = key.clone();
            callers.spawn(async move {
                backend
                    .acquire(&key, LeaseToken::new(), Duration::from_secs(5))
                    .await
            });
        }

        let mut peer = peers.recv().await.unwrap();
        assert_eq!(read_command(&mut peer).await[0], b"GET");
        write_bulk(&mut peer, b"approved-primary").await;
        let mut holder = None;
        for index in 0..100 {
            let command = read_command(&mut peer).await;
            assert_eq!(command[0], b"EVAL");
            assert_eq!(command[1], ACQUIRE);
            if index == 0 {
                holder = Some([command[5].as_slice(), b":1"].concat());
                peer.write_all(b"*2\r\n$8\r\nACQUIRED\r\n$1\r\n1\r\n")
                    .await
                    .unwrap();
            } else {
                let owner_value = holder.as_ref().unwrap();
                let mut response =
                    format!("*3\r\n$4\r\nBUSY\r\n${}\r\n", owner_value.len()).into_bytes();
                response.extend_from_slice(owner_value);
                response.extend_from_slice(b"\r\n:5000\r\n");
                peer.write_all(&response).await.unwrap();
            }
        }

        let mut acquired = None;
        let mut busy = Vec::new();
        while let Some(result) = callers.join_next().await {
            match result.unwrap().unwrap() {
                AcquireOutcome::Acquired(lease) => {
                    assert!(acquired.replace(lease).is_none());
                }
                AcquireOutcome::Busy(holder) => busy.push(holder),
            }
        }
        let winner = acquired.expect("one caller must acquire the lease");
        assert_eq!(busy.len(), 99);
        assert!(busy.iter().all(|candidate| {
            candidate.token == winner.token && candidate.generation == winner.generation
        }));

        owner
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn managed_owner_does_not_replay_an_uncertain_acquire() {
        let (owner, mut peers) = managed_owner(b"approved-primary");
        let backend = RedisBackend::with_managed_owner(owner.clone());
        let key = LeaseKey::new("ns", "k").unwrap();
        let acquiring = {
            let backend = backend.clone();
            let key = key.clone();
            tokio::spawn(async move {
                backend
                    .acquire(&key, LeaseToken::new(), Duration::from_secs(5))
                    .await
            })
        };

        let mut first = peers.recv().await.unwrap();
        assert_eq!(read_command(&mut first).await[0], b"GET");
        write_bulk(&mut first, b"approved-primary").await;
        let acquire = read_command(&mut first).await;
        assert_eq!(acquire[0], b"EVAL");
        assert_eq!(acquire[1], ACQUIRE);
        drop(first);
        let error = acquiring.await.unwrap().unwrap_err();
        assert_eq!(error.operation, BackendOperation::Acquire);
        assert_eq!(error.certainty, OperationCertainty::Unknown);

        let reading = {
            let backend = backend.clone();
            let key = key.clone();
            tokio::spawn(async move { backend.read_published(&key).await })
        };
        let mut replacement = peers.recv().await.unwrap();
        assert_eq!(read_command(&mut replacement).await[0], b"GET");
        write_bulk(&mut replacement, b"approved-primary").await;
        let read = read_command(&mut replacement).await;
        assert_eq!(read[0], b"EVAL");
        assert_eq!(read[1], READ_PUBLISHED);
        replacement.write_all(b"$-1\r\n").await.unwrap();
        assert!(reading.await.unwrap().unwrap().is_none());

        owner
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn managed_owner_keeps_operation_deadline_across_noscript_fallback() {
        let (owner, mut peers) = managed_owner(b"approved-primary");
        let backend = RedisBackend::with_managed_owner(owner.clone())
            .with_prepared_scripts()
            .with_timeout(Duration::from_millis(100));
        let key = LeaseKey::new("ns", "k").unwrap();
        let started = Instant::now();
        let mut reading = tokio::spawn(async move { backend.holder_advertisement(&key).await });

        let mut peer = peers.recv().await.unwrap();
        assert_eq!(read_command(&mut peer).await[0], b"GET");
        write_bulk(&mut peer, b"approved-primary").await;
        assert_eq!(read_command(&mut peer).await[0], b"EVALSHA");
        tokio::time::advance(Duration::from_millis(80)).await;
        peer.write_all(b"-NOSCRIPT not cached\r\n").await.unwrap();
        let fallback = read_command(&mut peer).await;
        assert_eq!(fallback[0], b"EVAL");
        assert_eq!(fallback[1], HOLDER);

        tokio::time::advance(Duration::from_millis(21)).await;
        let completed = tokio::time::timeout(Duration::from_millis(1), &mut reading).await;
        assert!(
            completed.is_ok(),
            "NOSCRIPT fallback reset the backend deadline"
        );
        let error = completed.unwrap().unwrap().unwrap_err();
        assert_eq!(error.operation, BackendOperation::ReadHolder);
        assert_eq!(error.certainty, OperationCertainty::NotApplied);
        assert!(started.elapsed() <= Duration::from_millis(101));
        drop(peer);
        owner
            .shutdown(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
    }
}
