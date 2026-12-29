extern crate core;

#[path = "../../../crates/tunnel-fs-core/src/capability.rs"]
mod capability;
#[path = "../../../crates/tunnel-fs-core/src/limits.rs"]
mod limits;
#[path = "../../../crates/tunnel-fs-core/src/path.rs"]
mod path;

use capability::{Capability, CapabilitySet, ClientOperation, Feature, FeatureSet, Primitive};
use limits::{LimitField, LimitRule, Limits};

fn grant_from_mask(mask: u8) -> CapabilitySet {
    let mut grant = CapabilitySet::DENY;
    for (index, capability) in Capability::ALL.iter().copied().enumerate() {
        if mask & (1 << index) != 0 {
            grant = grant.with(capability);
        }
    }
    grant
}

fn features_from_mask(mask: u8) -> FeatureSet {
    let mut features = FeatureSet::NONE;
    for (index, feature) in Feature::ALL.iter().copied().enumerate() {
        if mask & (1 << index) != 0 {
            features = features.with(feature);
        }
    }
    features
}

#[kani::proof]
#[kani::unwind(8)]
fn primitive_authorization_matches_its_requirements() {
    let grant = grant_from_mask(kani::any());
    let features = features_from_mask(kani::any());
    let primitive = Primitive::ALL[(kani::any::<u8>() as usize) % Primitive::ALL.len()];

    let feature_allowed = match primitive.required_feature() {
        None => true,
        Some(feature) => features.has(feature),
    };
    let expected =
        !grant.is_empty() && grant.allows_all(primitive.required_capabilities()) && feature_allowed;
    let actual = primitive.is_permitted(grant, features);

    assert_eq!(actual, expected);
    kani::cover!(grant.is_empty());
    kani::cover!(primitive.required_feature().is_some() && !feature_allowed);
    kani::cover!(actual);
}

#[kani::proof]
fn read_only_tracks_mutating_capabilities() {
    let grant = grant_from_mask(kani::any());
    let expected = !grant.allows(Capability::Write) && !grant.allows(Capability::Delete);

    assert_eq!(grant.is_read_only(), expected);
    kani::cover!(grant.is_read_only());
    kani::cover!(grant.allows(Capability::Write));
    kani::cover!(grant.allows(Capability::Delete));
}

#[kani::proof]
// Copy currently expands to ten primitive checks.
#[kani::unwind(12)]
fn operation_advertisement_requires_all_primitives() {
    let grant = grant_from_mask(kani::any());
    let features = features_from_mask(kani::any());
    let operation = ClientOperation::ALL[(kani::any::<u8>() as usize) % ClientOperation::ALL.len()];

    let all_primitives_permitted = operation
        .primitives()
        .iter()
        .all(|primitive| primitive.is_permitted(grant, features));
    let advertised = operation.is_available(grant, features);
    assert_eq!(advertised, all_primitives_permitted);
    if matches!(operation, ClientOperation::Copy) && advertised {
        assert!(grant.allows(Capability::Read));
        assert!(grant.allows(Capability::Write));
        assert!(grant.allows(Capability::List));
    }

    kani::cover!(advertised);
    kani::cover!(!advertised);
    kani::cover!(matches!(operation, ClientOperation::Copy) && advertised);
}

#[kani::proof]
#[kani::unwind(16)]
fn limit_reduction_never_raises() {
    let field = LimitField::ALL[(kani::any::<u8>() as usize) % LimitField::ALL.len()];
    let requested: u64 = kani::any();
    let current = Limits::PROFILE_DEFAULT;
    let previous = current.get(field);
    let result = current.reduce_to(field, requested);
    let reduction_succeeded = result.is_ok();

    if requested > previous {
        let error = result.unwrap_err();
        assert_eq!(error.field(), field);
        assert_eq!(error.rule(), LimitRule::NotAReduction);
    } else if let Ok(reduced) = result {
        assert_eq!(reduced.get(field), requested);
        assert!(reduced.get(field) <= previous);
        for other in LimitField::ALL.iter().copied() {
            if other != field {
                assert_eq!(reduced.get(other), current.get(other));
            }
        }
    }

    kani::cover!(requested > previous);
    kani::cover!(requested == previous && reduction_succeeded);
    kani::cover!(requested < previous && reduction_succeeded);
}
