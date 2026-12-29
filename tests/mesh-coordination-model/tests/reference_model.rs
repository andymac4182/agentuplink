#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use mesh_coordination::{
    AcquireOutcome, AdvertisementAcquireOutcome, BackendError, BackendErrorKind, BackendFuture,
    BackendOperation, HolderAdvertisement, HolderAdvertisements, InMemoryBackend, Lease,
    LeaseBackend, LeaseKey, LeaseToken, MutationOutcome, OperationCertainty, PublishedOutcome,
    PublishedValue,
};
use uuid::Uuid;

const MEMORY_SEEDS: [u64; 16] = [
    0x348, 0x349, 0x34a, 0x34b, 0x34c, 0x34d, 0x34e, 0x34f, 0x350, 0x351, 0x352, 0x353, 0x354,
    0x355, 0x356, 0x357,
];
#[cfg(feature = "redis")]
const REDIS_SEEDS: [u64; 2] = [0x348, 0x34f];
const RANDOM_ACTIONS_PER_TRACE: usize = 24;
const MAX_TEST_KEYS: [KeyId; 4] = [
    KeyId { tenant: 0, name: 0 },
    KeyId { tenant: 0, name: 1 },
    KeyId { tenant: 1, name: 0 },
    KeyId { tenant: 1, name: 1 },
];
const AD_OBJECT: KeyId = KeyId { tenant: 0, name: 1 };

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct KeyId {
    tenant: u8,
    name: u8,
}

#[derive(Clone, Copy, Debug)]
struct Timing {
    first_lease_ms: u64,
    replacement_lease_ms: u64,
    other_tenant_lease_ms: u64,
    publication_ms: u64,
    advertisement_ms: u64,
    delay_ms: u64,
}

const MEMORY_TIMING: Timing = Timing {
    first_lease_ms: 12,
    replacement_lease_ms: 48,
    other_tenant_lease_ms: 96,
    publication_ms: 36,
    advertisement_ms: 12,
    delay_ms: 45,
};

#[cfg(feature = "redis")]
const REDIS_TIMING: Timing = Timing {
    first_lease_ms: 260,
    replacement_lease_ms: 900,
    other_tenant_lease_ms: 1_300,
    publication_ms: 700,
    advertisement_ms: 260,
    delay_ms: 70,
};

#[derive(Clone, Copy, Debug)]
enum ExpiryTarget {
    Lease(KeyId),
    Publication(KeyId),
    Advertisement { object: KeyId, holder: u8 },
}

#[derive(Clone, Debug)]
enum Action {
    Acquire {
        slot: u16,
        key: KeyId,
        ttl_ms: u64,
    },
    Renew {
        slot: u16,
        ttl_ms: u64,
    },
    Expire(ExpiryTarget),
    DelayOwner {
        slot: u16,
        delay_ms: u64,
    },
    DropCaller {
        slot: u16,
    },
    Publish {
        slot: u16,
        value: u16,
        ttl_ms: u64,
    },
    Complete {
        slot: u16,
        value: u16,
        ttl_ms: u64,
        reply_lost: bool,
    },
    Release {
        slot: u16,
    },
    Advertise {
        slot: u16,
        object: KeyId,
        holder: u8,
        ttl_ms: u64,
    },
    Withdraw {
        slot: u16,
    },
}

#[derive(Clone, Debug)]
struct Trace {
    seed: u64,
    actions: Vec<Action>,
}

impl Trace {
    fn render(&self) -> String {
        let mut rendered = format!("seed={:#x}\n", self.seed);
        for (index, action) in self.actions.iter().enumerate() {
            let _ = writeln!(rendered, "{index:02}: {}", action.render());
        }
        rendered
    }
}

impl Action {
    fn render(&self) -> String {
        match self {
            Self::Acquire { slot, key, ttl_ms } => {
                format!("acquire owner={slot} key={key:?} ttl_ms={ttl_ms}")
            }
            Self::Renew { slot, ttl_ms } => format!("renew owner={slot} ttl_ms={ttl_ms}"),
            Self::Expire(ExpiryTarget::Lease(key)) => format!("expire lease key={key:?}"),
            Self::Expire(ExpiryTarget::Publication(key)) => {
                format!("expire publication key={key:?}")
            }
            Self::Expire(ExpiryTarget::Advertisement { object, holder }) => {
                format!("expire advertisement object={object:?} holder={holder}")
            }
            Self::DelayOwner { slot, delay_ms } => {
                format!("delay owner={slot} for_ms={delay_ms}")
            }
            Self::DropCaller { slot } => format!("drop caller owner={slot}"),
            Self::Publish {
                slot,
                value,
                ttl_ms,
            } => format!("publish owner={slot} value={value} ttl_ms={ttl_ms}"),
            Self::Complete {
                slot,
                value,
                ttl_ms,
                reply_lost,
            } => format!(
                "complete owner={slot} value={value} ttl_ms={ttl_ms} reply_lost={reply_lost}"
            ),
            Self::Release { slot } => format!("release owner={slot}"),
            Self::Advertise {
                slot,
                object,
                holder,
                ttl_ms,
            } => format!("advertise slot={slot} object={object:?} holder={holder} ttl_ms={ttl_ms}"),
            Self::Withdraw { slot } => format!("withdraw advertisement slot={slot}"),
        }
    }
}

#[derive(Clone, Copy)]
enum ClockMode {
    Virtual,
    #[cfg(feature = "redis")]
    Wall,
}

#[derive(Clone, Debug)]
struct ExpectedHolder {
    token: LeaseToken,
    generation: u64,
    expires_at_ms: u64,
}

#[derive(Clone, Debug)]
struct ExpectedPublication {
    token: LeaseToken,
    generation: u64,
    outcome: PublishedOutcome,
    expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct AdKey {
    object: KeyId,
    holder: u8,
}

#[derive(Default)]
struct ReferenceModel {
    now_ms: u64,
    holders: BTreeMap<KeyId, ExpectedHolder>,
    last_generation: BTreeMap<KeyId, u64>,
    publications: BTreeMap<KeyId, ExpectedPublication>,
    advertisements: BTreeMap<AdKey, ExpectedHolder>,
    last_ad_generation: BTreeMap<AdKey, u64>,
    owner_leases: BTreeMap<u16, Lease>,
    ad_leases: BTreeMap<u16, (AdKey, Lease)>,
}

impl ReferenceModel {
    fn advance(&mut self, millis: u64) {
        self.now_ms = self.now_ms.saturating_add(millis);
        self.prune_expired();
    }

    fn prune_expired(&mut self) {
        self.holders
            .retain(|_, holder| holder.expires_at_ms > self.now_ms);
        self.publications
            .retain(|_, publication| publication.expires_at_ms > self.now_ms);
        self.advertisements
            .retain(|_, holder| holder.expires_at_ms > self.now_ms);
    }

    fn next_expiry(&self, target: ExpiryTarget) -> Option<u64> {
        match target {
            ExpiryTarget::Lease(key) => self.holders.get(&key).map(|holder| holder.expires_at_ms),
            ExpiryTarget::Publication(key) => self
                .publications
                .get(&key)
                .map(|publication| publication.expires_at_ms),
            ExpiryTarget::Advertisement { object, holder } => self
                .advertisements
                .get(&AdKey { object, holder })
                .map(|advertisement| advertisement.expires_at_ms),
        }
    }

    fn live_holder(&self, key: KeyId) -> Option<&ExpectedHolder> {
        self.holders
            .get(&key)
            .filter(|holder| holder.expires_at_ms > self.now_ms)
    }

    fn live_publication(&self, key: KeyId) -> Option<&ExpectedPublication> {
        self.publications
            .get(&key)
            .filter(|publication| publication.expires_at_ms > self.now_ms)
    }

    fn live_advertisement(&self, key: AdKey) -> Option<&ExpectedHolder> {
        self.advertisements
            .get(&key)
            .filter(|advertisement| advertisement.expires_at_ms > self.now_ms)
    }

    fn lease_is_current(&self, key: KeyId, lease: &Lease) -> bool {
        self.live_holder(key).is_some_and(|holder| {
            holder.token == lease.token && holder.generation == lease.generation
        })
    }

    fn current_ad_lease(&self, key: AdKey, lease: &Lease) -> bool {
        self.live_advertisement(key).is_some_and(|holder| {
            holder.token == lease.token && holder.generation == lease.generation
        })
    }

    fn set_publication(
        &mut self,
        key: KeyId,
        lease: &Lease,
        outcome: PublishedOutcome,
        ttl_ms: u64,
    ) {
        self.publications.insert(
            key,
            ExpectedPublication {
                token: lease.token,
                generation: lease.generation,
                outcome,
                expires_at_ms: self.now_ms.saturating_add(ttl_ms),
            },
        );
    }
}

#[derive(Debug)]
struct TraceFailure {
    step: usize,
    action: String,
    reason: String,
}

async fn run_trace(
    backend: Arc<dyn LeaseBackend>,
    trace: &Trace,
    clock: ClockMode,
) -> Result<(), TraceFailure> {
    let advertisements = HolderAdvertisements::new(backend.clone());
    let mut model = ReferenceModel::default();

    for (step, action) in trace.actions.iter().enumerate() {
        if let Err(reason) = execute_action(
            &backend,
            &advertisements,
            &mut model,
            trace.seed,
            action,
            clock,
        )
        .await
        {
            return Err(TraceFailure {
                step,
                action: action.render(),
                reason,
            });
        }
        if let Err(reason) = check_snapshots(&backend, &advertisements, &model, trace.seed).await {
            return Err(TraceFailure {
                step,
                action: action.render(),
                reason,
            });
        }
    }
    Ok(())
}

async fn execute_action(
    backend: &Arc<dyn LeaseBackend>,
    advertisements: &HolderAdvertisements<dyn LeaseBackend>,
    model: &mut ReferenceModel,
    seed: u64,
    action: &Action,
    clock: ClockMode,
) -> Result<(), String> {
    match action {
        Action::Acquire { slot, key, ttl_ms } => {
            let key_value = lease_key(seed, *key);
            let token = token_for(seed, u128::from(*slot) + 1);
            let expected_holder = model.live_holder(*key).cloned();
            let actual = backend.acquire(&key_value, token, ms(*ttl_ms)).await;
            match (expected_holder, actual) {
                (Some(expected), Ok(AcquireOutcome::Busy(holder))) => {
                    compare_holder(&expected, holder, "acquire busy result")?;
                }
                (Some(expected), Ok(AcquireOutcome::Acquired(_))) => {
                    return Err(format!(
                        "acquire displaced current owner token={:?} generation={}",
                        expected.token, expected.generation
                    ));
                }
                (Some(_), Err(error)) => return Err(format!("busy acquire failed: {error}")),
                (None, Ok(AcquireOutcome::Busy(holder))) => {
                    return Err(format!(
                        "acquire returned busy without modeled owner token={:?} generation={}",
                        holder.token, holder.generation
                    ));
                }
                (None, Ok(AcquireOutcome::Acquired(lease))) => {
                    if lease.key != key_value || lease.token != token {
                        return Err("acquire returned a lease for another key or token".into());
                    }
                    if model
                        .last_generation
                        .get(key)
                        .is_some_and(|last| lease.generation <= *last)
                    {
                        return Err(format!(
                            "fencing generation did not advance: previous={} acquired={}",
                            model.last_generation[key], lease.generation
                        ));
                    }
                    model.last_generation.insert(*key, lease.generation);
                    model.holders.insert(
                        *key,
                        ExpectedHolder {
                            token: lease.token,
                            generation: lease.generation,
                            expires_at_ms: model.now_ms.saturating_add(*ttl_ms),
                        },
                    );
                    model.owner_leases.insert(*slot, lease);
                }
                (None, Err(error)) => return Err(format!("acquire failed: {error}")),
            }
        }
        Action::Renew { slot, ttl_ms } => {
            if let Some(lease) = model.owner_leases.get(slot).cloned() {
                let key = key_id(seed, &lease.key);
                let current = model.lease_is_current(key, &lease);
                let actual = backend.renew(&lease, ms(*ttl_ms)).await;
                match (current, actual) {
                    (true, Ok(MutationOutcome::Applied)) => {
                        if let Some(holder) = model.holders.get_mut(&key) {
                            holder.expires_at_ms = model.now_ms.saturating_add(*ttl_ms);
                        }
                    }
                    (false, Ok(MutationOutcome::NotOwner)) => {}
                    (true, Ok(MutationOutcome::NotOwner)) => {
                        return Err("current owner could not renew its lease".into());
                    }
                    (false, Ok(MutationOutcome::Applied)) => {
                        return Err("stale owner renewed a current lease".into());
                    }
                    (_, Err(error)) => return Err(format!("renew failed: {error}")),
                }
            }
        }
        Action::Expire(target) => {
            let deadline = model.next_expiry(*target).unwrap_or(model.now_ms);
            let elapsed = deadline
                .saturating_sub(model.now_ms)
                .saturating_add(1)
                .max(1);
            advance_clock(clock, elapsed).await;
            model.advance(elapsed);
        }
        Action::DelayOwner { slot: _, delay_ms } => {
            advance_clock(clock, *delay_ms).await;
            model.advance(*delay_ms);
        }
        Action::DropCaller { slot: _ } => {
            // The backend has no caller-lifecycle hook. Dropping the caller
            // deliberately leaves the owner lease until explicit expiry.
        }
        Action::Publish {
            slot,
            value,
            ttl_ms,
        } => {
            if let Some(lease) = model.owner_leases.get(slot).cloned() {
                let key = key_id(seed, &lease.key);
                let current = model.lease_is_current(key, &lease);
                let outcome = test_outcome(seed, *value);
                match (
                    current,
                    backend.publish(&lease, outcome.clone(), ms(*ttl_ms)).await,
                ) {
                    (true, Ok(MutationOutcome::Applied)) => {
                        model.set_publication(key, &lease, outcome, *ttl_ms);
                    }
                    (false, Ok(MutationOutcome::NotOwner)) => {}
                    (true, Ok(MutationOutcome::NotOwner)) => {
                        return Err("current owner could not publish".into());
                    }
                    (false, Ok(MutationOutcome::Applied)) => {
                        return Err("stale owner changed a publication".into());
                    }
                    (_, Err(error)) => return Err(format!("publish failed: {error}")),
                }
            }
        }
        Action::Complete {
            slot,
            value,
            ttl_ms,
            reply_lost,
        } => {
            if let Some(lease) = model.owner_leases.get(slot).cloned() {
                let key = key_id(seed, &lease.key);
                let current = model.lease_is_current(key, &lease);
                let outcome = test_outcome(seed, *value);
                let previous_publication = model.live_publication(key).cloned();
                let actual = backend.complete(&lease, outcome.clone(), ms(*ttl_ms)).await;
                if *reply_lost {
                    if !current {
                        return Err("lost-reply injection targeted a stale completion".into());
                    }
                    match actual {
                        Err(error)
                            if error.operation == BackendOperation::Complete
                                && error.certainty == OperationCertainty::Unknown => {}
                        other => {
                            return Err(format!(
                                "lost-reply step did not return an unknown completion: {other:?}"
                            ));
                        }
                    }
                    let holder_after = backend.holder_advertisement(&lease.key).await;
                    let published_after = backend.read_published(&lease.key).await;
                    let holder_after = holder_after.map_err(|error| {
                        format!("holder observation after unknown reply failed: {error}")
                    })?;
                    let published_after = published_after.map_err(|error| {
                        format!("publication observation after unknown reply failed: {error}")
                    })?;
                    let applied = holder_after.is_none()
                        && publication_matches(
                            published_after.as_ref(),
                            Some(&ExpectedPublication {
                                token: lease.token,
                                generation: lease.generation,
                                outcome: outcome.clone(),
                                expires_at_ms: model.now_ms.saturating_add(*ttl_ms),
                            }),
                        );
                    let not_applied = holder_matches(holder_after, model.live_holder(key))
                        && publication_matches(
                            published_after.as_ref(),
                            previous_publication.as_ref(),
                        );
                    if applied == not_applied {
                        return Err(format!(
                            "unknown completion resolved to a non-atomic store state (applied={applied}, not_applied={not_applied})"
                        ));
                    }
                    if applied {
                        model.set_publication(key, &lease, outcome, *ttl_ms);
                        model.holders.remove(&key);
                    }
                } else {
                    match (current, actual) {
                        (true, Ok(MutationOutcome::Applied)) => {
                            model.set_publication(key, &lease, outcome, *ttl_ms);
                            model.holders.remove(&key);
                        }
                        (false, Ok(MutationOutcome::NotOwner)) => {}
                        (true, Ok(MutationOutcome::NotOwner)) => {
                            return Err("current owner could not complete".into());
                        }
                        (false, Ok(MutationOutcome::Applied)) => {
                            return Err("stale owner completed a newer lease".into());
                        }
                        (_, Err(error)) => return Err(format!("complete failed: {error}")),
                    }
                }
            }
        }
        Action::Release { slot } => {
            if let Some(lease) = model.owner_leases.get(slot).cloned() {
                let key = key_id(seed, &lease.key);
                let current = model.lease_is_current(key, &lease);
                match (current, backend.release(&lease).await) {
                    (true, Ok(MutationOutcome::Applied)) => {
                        model.holders.remove(&key);
                    }
                    (false, Ok(MutationOutcome::NotOwner)) => {}
                    (true, Ok(MutationOutcome::NotOwner)) => {
                        return Err("current owner could not release its lease".into());
                    }
                    (false, Ok(MutationOutcome::Applied)) => {
                        let after =
                            backend
                                .holder_advertisement(&lease.key)
                                .await
                                .map_err(|error| {
                                    format!("stale release applied but holder read failed: {error}")
                                })?;
                        if after.is_some() {
                            return Err(format!(
                                "stale release expected NotOwner, got Applied; newer holder unexpectedly remains={after:?}"
                            ));
                        }
                        return Err(
                            "stale release expected NotOwner, got Applied; holder after mutation=None"
                                .into(),
                        );
                    }
                    (_, Err(error)) => return Err(format!("release failed: {error}")),
                }
            }
        }
        Action::Advertise {
            slot,
            object,
            holder,
            ttl_ms,
        } => {
            let ad_key = AdKey {
                object: *object,
                holder: *holder,
            };
            let object_key = lease_key(seed, *object);
            let holder_token = holder_token(seed, *holder);
            let expected_advertisement = model.live_advertisement(ad_key).cloned();
            let actual = advertisements
                .advertise(&object_key, holder_token, ms(*ttl_ms))
                .await;
            match (expected_advertisement, actual) {
                (Some(expected), Ok(AdvertisementAcquireOutcome::AlreadyActive(actual))) => {
                    compare_holder(&expected, actual, "existing advertisement")?;
                }
                (Some(expected), Ok(AdvertisementAcquireOutcome::Created(_))) => {
                    return Err(format!(
                        "active advertisement was replaced token={:?} generation={}",
                        expected.token, expected.generation
                    ));
                }
                (Some(_), Err(error)) => return Err(format!("advertise failed: {error}")),
                (None, Ok(AdvertisementAcquireOutcome::AlreadyActive(actual))) => {
                    return Err(format!(
                        "advertisement busy without modeled owner token={:?} generation={}",
                        actual.token, actual.generation
                    ));
                }
                (None, Ok(AdvertisementAcquireOutcome::Created(lease))) => {
                    if !lease.key.is_internal() {
                        return Err("advertisement did not use its private backend key".into());
                    }
                    if model
                        .last_ad_generation
                        .get(&ad_key)
                        .is_some_and(|last| lease.generation <= *last)
                    {
                        return Err(format!(
                            "advertisement fence did not advance: previous={} acquired={}",
                            model.last_ad_generation[&ad_key], lease.generation
                        ));
                    }
                    model.last_ad_generation.insert(ad_key, lease.generation);
                    model.advertisements.insert(
                        ad_key,
                        ExpectedHolder {
                            token: lease.token,
                            generation: lease.generation,
                            expires_at_ms: model.now_ms.saturating_add(*ttl_ms),
                        },
                    );
                    model.ad_leases.insert(*slot, (ad_key, lease));
                }
                (None, Err(error)) => return Err(format!("advertise failed: {error}")),
            }
        }
        Action::Withdraw { slot } => {
            if let Some((ad_key, lease)) = model.ad_leases.get(slot).cloned() {
                let current = model.current_ad_lease(ad_key, &lease);
                match (current, advertisements.withdraw(&lease).await) {
                    (true, Ok(MutationOutcome::Applied)) => {
                        model.advertisements.remove(&ad_key);
                    }
                    (false, Ok(MutationOutcome::NotOwner)) => {}
                    (true, Ok(MutationOutcome::NotOwner)) => {
                        return Err("current advertisement could not be withdrawn".into());
                    }
                    (false, Ok(MutationOutcome::Applied)) => {
                        return Err("stale withdrawal removed a replacement advertisement".into());
                    }
                    (_, Err(error)) => return Err(format!("withdraw failed: {error}")),
                }
            }
        }
    }
    Ok(())
}

async fn advance_clock(clock: ClockMode, millis: u64) {
    match clock {
        ClockMode::Virtual => tokio::time::advance(ms(millis)).await,
        #[cfg(feature = "redis")]
        ClockMode::Wall => tokio::time::sleep(ms(millis)).await,
    }
    tokio::task::yield_now().await;
}

async fn check_snapshots(
    backend: &Arc<dyn LeaseBackend>,
    advertisements: &HolderAdvertisements<dyn LeaseBackend>,
    model: &ReferenceModel,
    seed: u64,
) -> Result<(), String> {
    for key in MAX_TEST_KEYS {
        let public_key = lease_key(seed, key);
        let actual_holder = backend
            .holder_advertisement(&public_key)
            .await
            .map_err(|error| format!("holder read failed: {error}"))?;
        if !holder_matches(actual_holder, model.live_holder(key)) {
            return Err(format!("holder model mismatch for {key:?}"));
        }
        let actual_publication = backend
            .read_published(&public_key)
            .await
            .map_err(|error| format!("publication read failed: {error}"))?;
        if !publication_matches(actual_publication.as_ref(), model.live_publication(key)) {
            return Err(format!("publication model mismatch for {key:?}"));
        }
    }

    for holder in [0, 1] {
        let object_key = lease_key(seed, AD_OBJECT);
        let ad_key = AdKey {
            object: AD_OBJECT,
            holder,
        };
        let actual = advertisements
            .read(&object_key, holder_token(seed, holder))
            .await
            .map_err(|error| format!("advertisement read failed: {error}"))?;
        if !holder_matches(actual, model.live_advertisement(ad_key)) {
            return Err(format!("advertisement model mismatch for {ad_key:?}"));
        }
    }
    Ok(())
}

fn compare_holder(
    expected: &ExpectedHolder,
    actual: HolderAdvertisement,
    context: &str,
) -> Result<(), String> {
    if expected.token != actual.token || expected.generation != actual.generation {
        return Err(format!(
            "{context} disagreed: expected token={:?}/generation={}, got token={:?}/generation={}",
            expected.token, expected.generation, actual.token, actual.generation
        ));
    }
    if actual.expires_in.is_zero() || actual.expires_in > Duration::from_secs(30) {
        return Err(format!("{context} returned an invalid remaining expiry"));
    }
    Ok(())
}

fn holder_matches(actual: Option<HolderAdvertisement>, expected: Option<&ExpectedHolder>) -> bool {
    match (actual, expected) {
        (None, None) => true,
        (Some(actual), Some(expected)) => {
            actual.token == expected.token
                && actual.generation == expected.generation
                && !actual.expires_in.is_zero()
                && actual.expires_in <= Duration::from_secs(30)
        }
        _ => false,
    }
}

fn publication_matches(
    actual: Option<&PublishedValue>,
    expected: Option<&ExpectedPublication>,
) -> bool {
    match (actual, expected) {
        (None, None) => true,
        (Some(actual), Some(expected)) => {
            actual.token == expected.token
                && actual.generation == expected.generation
                && actual.outcome == expected.outcome
                && !actual.expires_in.is_zero()
                && actual.expires_in <= Duration::from_secs(30)
        }
        _ => false,
    }
}

fn test_outcome(seed: u64, value: u16) -> PublishedOutcome {
    PublishedOutcome::Success(Bytes::from(format!("trace-{seed:x}-value-{value}")))
}

fn lease_key(seed: u64, key: KeyId) -> LeaseKey {
    LeaseKey::new(
        format!("tenant-{seed:x}-{}", key.tenant),
        format!("resource-{}", key.name),
    )
    .expect("synthetic key is valid")
}

fn key_id(seed: u64, key: &LeaseKey) -> KeyId {
    for key_id in MAX_TEST_KEYS {
        if lease_key(seed, key_id) == *key {
            return key_id;
        }
    }
    panic!("model received an unknown public lease key")
}

fn token_for(seed: u64, discriminator: u128) -> LeaseToken {
    let mut value = (u128::from(seed) << 64) | (discriminator & 0x0000_ffff_ffff_ffff);
    value &= !(0xf_u128 << 76);
    value |= 4_u128 << 76;
    value &= !(0x3_u128 << 62);
    value |= 0x2_u128 << 62;
    LeaseToken::from_uuid(Uuid::from_u128(value))
}

fn holder_token(seed: u64, holder: u8) -> LeaseToken {
    token_for(seed, 0x1000 + u128::from(holder))
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value.max(1))
}

fn generated_trace(seed: u64, timing: Timing, random_actions: usize) -> Trace {
    let key_a = KeyId { tenant: 0, name: 0 };
    let key_b = KeyId { tenant: 1, name: 0 };
    let mut actions = vec![
        Action::Acquire {
            slot: 0,
            key: key_a,
            ttl_ms: timing.first_lease_ms,
        },
        Action::Acquire {
            slot: 99,
            key: key_a,
            ttl_ms: timing.replacement_lease_ms,
        },
        Action::Acquire {
            slot: 1,
            key: key_b,
            ttl_ms: timing.other_tenant_lease_ms,
        },
        Action::DropCaller { slot: 0 },
        Action::Expire(ExpiryTarget::Lease(key_a)),
        Action::Acquire {
            slot: 2,
            key: key_a,
            ttl_ms: timing.replacement_lease_ms,
        },
        Action::DelayOwner {
            slot: 2,
            delay_ms: timing.delay_ms,
        },
        Action::Renew {
            slot: 2,
            ttl_ms: timing.replacement_lease_ms,
        },
        Action::Renew {
            slot: 0,
            ttl_ms: timing.replacement_lease_ms,
        },
        Action::Publish {
            slot: 0,
            value: 1,
            ttl_ms: timing.publication_ms,
        },
        Action::Release { slot: 0 },
        Action::Complete {
            slot: 2,
            value: 2,
            ttl_ms: timing.publication_ms,
            reply_lost: true,
        },
        Action::Release { slot: 1 },
        Action::Acquire {
            slot: 3,
            key: key_a,
            ttl_ms: timing.replacement_lease_ms,
        },
        Action::Publish {
            slot: 3,
            value: 3,
            ttl_ms: timing.publication_ms,
        },
        Action::Advertise {
            slot: 100,
            object: AD_OBJECT,
            holder: 0,
            ttl_ms: timing.advertisement_ms,
        },
        Action::Expire(ExpiryTarget::Advertisement {
            object: AD_OBJECT,
            holder: 0,
        }),
        Action::Advertise {
            slot: 101,
            object: AD_OBJECT,
            holder: 0,
            ttl_ms: timing.replacement_lease_ms,
        },
        Action::Withdraw { slot: 100 },
        Action::Release { slot: 3 },
        Action::Expire(ExpiryTarget::Publication(key_a)),
    ];

    let mut rng = TraceRng::new(seed ^ 0x9483_62b1);
    let mut next_slot = 4_u16;
    let mut known_slots = vec![0, 1, 2, 3];
    for index in 0..random_actions {
        let action = match rng.next() % 7 {
            0 => {
                let slot = next_slot;
                next_slot = next_slot.saturating_add(1);
                known_slots.push(slot);
                Action::Acquire {
                    slot,
                    key: MAX_TEST_KEYS[(rng.next() as usize) % MAX_TEST_KEYS.len()],
                    ttl_ms: timing.replacement_lease_ms,
                }
            }
            1 => Action::Renew {
                slot: known_slots[(rng.next() as usize) % known_slots.len()],
                ttl_ms: timing.replacement_lease_ms,
            },
            2 => Action::Publish {
                slot: known_slots[(rng.next() as usize) % known_slots.len()],
                value: 10 + index as u16,
                ttl_ms: timing.publication_ms,
            },
            3 => Action::Complete {
                slot: known_slots[(rng.next() as usize) % known_slots.len()],
                value: 100 + index as u16,
                ttl_ms: timing.publication_ms,
                reply_lost: false,
            },
            4 => Action::Release {
                slot: known_slots[(rng.next() as usize) % known_slots.len()],
            },
            5 => Action::DelayOwner {
                slot: known_slots[(rng.next() as usize) % known_slots.len()],
                delay_ms: 1 + rng.next() % timing.delay_ms.max(1),
            },
            _ => Action::DropCaller {
                slot: known_slots[(rng.next() as usize) % known_slots.len()],
            },
        };
        actions.push(action);
    }
    Trace { seed, actions }
}

struct TraceRng(u64);

impl TraceRng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}

#[tokio::test(start_paused = true)]
async fn bounded_seeded_traces_match_the_memory_reference_model() {
    for seed in MEMORY_SEEDS {
        let backend: Arc<dyn LeaseBackend> =
            Arc::new(InMemoryBackend::new(256).expect("in-memory backend starts on this runtime"));
        let backend = Arc::new(LostCompleteReplyBackend::new(backend, seed & 1 == 0));
        let backend: Arc<dyn LeaseBackend> = backend;
        let trace = generated_trace(seed, MEMORY_TIMING, RANDOM_ACTIONS_PER_TRACE);
        if let Err(failure) = run_trace(backend, &trace, ClockMode::Virtual).await {
            panic!(
                "reference model failed at step {}: {}\n{}\nreason: {}",
                failure.step,
                failure.action,
                trace.render(),
                failure.reason
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn stale_release_test_double_reports_minimal_replay() {
    let seed = 0x348;
    let key = KeyId { tenant: 0, name: 0 };
    let trace = Trace {
        seed,
        actions: vec![
            Action::Acquire {
                slot: 0,
                key,
                ttl_ms: MEMORY_TIMING.first_lease_ms,
            },
            Action::Expire(ExpiryTarget::Lease(key)),
            Action::Acquire {
                slot: 1,
                key,
                ttl_ms: MEMORY_TIMING.replacement_lease_ms,
            },
            Action::Release { slot: 0 },
        ],
    };
    let inner: Arc<dyn LeaseBackend> =
        Arc::new(InMemoryBackend::new(16).expect("in-memory backend starts on this runtime"));
    let backend: Arc<dyn LeaseBackend> = Arc::new(StaleReleaseBackend { inner });
    let failure = run_trace(backend, &trace, ClockMode::Virtual)
        .await
        .expect_err("reference model should reject the deliberately stale release");
    assert_eq!(failure.step, 3);
    assert!(failure.reason.contains("expected NotOwner, got Applied"));
    assert!(failure.reason.contains("holder after mutation=None"));
    println!("reference model caught the intentionally stale test double");
    println!("model finding: {}", failure.reason);
    println!("smallest replayable trace:\n{}", trace.render());
}

struct LostCompleteReplyBackend {
    inner: Arc<dyn LeaseBackend>,
    armed: AtomicBool,
    apply_before_reply_loss: bool,
}

impl LostCompleteReplyBackend {
    fn new(inner: Arc<dyn LeaseBackend>, apply_before_reply_loss: bool) -> Self {
        Self {
            inner,
            armed: AtomicBool::new(true),
            apply_before_reply_loss,
        }
    }
}

impl LeaseBackend for LostCompleteReplyBackend {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.inner.acquire(key, token, ttl)
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        self.inner.renew(lease, ttl)
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.publish(lease, outcome, ttl)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        let inner = self.inner.clone();
        let inject_unknown = self.armed.swap(false, Ordering::SeqCst);
        let apply_before_reply_loss = self.apply_before_reply_loss;
        Box::pin(async move {
            if !inject_unknown {
                return inner.complete(lease, outcome, ttl).await;
            }
            if apply_before_reply_loss {
                let applied = inner.complete(lease, outcome, ttl).await?;
                if applied == MutationOutcome::Applied {
                    return Err(unknown_complete_error());
                }
                return Ok(applied);
            }
            Err(unknown_complete_error())
        })
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

fn unknown_complete_error() -> BackendError {
    BackendError::new(
        BackendOperation::Complete,
        OperationCertainty::Unknown,
        BackendErrorKind::Unavailable,
    )
}

struct StaleReleaseBackend {
    inner: Arc<dyn LeaseBackend>,
}

impl LeaseBackend for StaleReleaseBackend {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.inner.acquire(key, token, ttl)
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        self.inner.renew(lease, ttl)
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.publish(lease, outcome, ttl)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.complete(lease, outcome, ttl)
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, stale_lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let current = inner.holder_advertisement(&stale_lease.key).await?;
            if let Some(current) = current {
                let substituted = Lease {
                    key: stale_lease.key.clone(),
                    token: current.token,
                    generation: current.generation,
                };
                inner.release(&substituted).await
            } else {
                inner.release(stale_lease).await
            }
        })
    }
}

#[cfg(feature = "redis")]
mod redis_target {
    use std::net::SocketAddr;
    use std::process::{Child, Command, Stdio};

    use mesh_coordination::redis::RedisBackend;
    use redis_transport::{SharedConfig, share_verified};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    struct DisposableRedis {
        child: Child,
        address: SocketAddr,
    }

    impl DisposableRedis {
        async fn start() -> Self {
            let reservation = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("reserve a disposable Redis port");
            let address = reservation.local_addr().expect("reserved socket address");
            drop(reservation);

            let mut child = Command::new("redis-server")
                .arg("--bind")
                .arg("127.0.0.1")
                .arg("--port")
                .arg(address.port().to_string())
                .arg("--save")
                .arg("")
                .arg("--appendonly")
                .arg("no")
                .arg("--protected-mode")
                .arg("yes")
                .arg("--daemonize")
                .arg("no")
                .arg("--loglevel")
                .arg("warning")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("opt-in Redis test requires redis-server on PATH");

            for _ in 0..200 {
                if TcpStream::connect(address).await.is_ok() {
                    return Self { child, address };
                }
                if let Some(status) = child.try_wait().expect("read Redis process status") {
                    panic!("disposable Redis exited before becoming ready: {status}");
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = child.kill();
            let _ = child.wait();
            panic!("disposable Redis did not accept a loopback connection");
        }
    }

    impl Drop for DisposableRedis {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn representative_seeded_traces_match_the_redis_reference_model() {
        let redis = DisposableRedis::start().await;
        let stream = TcpStream::connect(redis.address)
            .await
            .expect("connect to disposable Redis");
        let backend: Arc<dyn LeaseBackend> = Arc::new(RedisBackend::new(share_verified(
            stream,
            SharedConfig::default(),
        )));

        for seed in REDIS_SEEDS {
            let isolated: Arc<dyn LeaseBackend> = backend.clone();
            let isolated = Arc::new(LostCompleteReplyBackend::new(isolated, seed & 1 == 0));
            let isolated: Arc<dyn LeaseBackend> = isolated;
            let trace = generated_trace(seed, REDIS_TIMING, 4);
            if let Err(failure) = run_trace(isolated, &trace, ClockMode::Wall).await {
                panic!(
                    "Redis reference model failed at step {}: {}\n{}\nreason: {}",
                    failure.step,
                    failure.action,
                    trace.render(),
                    failure.reason
                );
            }
        }
    }
}
