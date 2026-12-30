use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[path = "../../../crates/tunnel-cua/src/endpoint.rs"]
mod endpoint;

use endpoint::{BackendEndpoint, EndpointError};

#[kani::proof]
fn ipv4_admission_checks_port_and_loopback_block() {
    let bits: u32 = kani::any();
    let port: u16 = kani::any();
    let address = SocketAddr::from((Ipv4Addr::from(bits), port));
    let observed = BackendEndpoint::new(address).map(|endpoint| endpoint.address());
    let expected = if port == 0 {
        Err(EndpointError::ZeroPort)
    } else if bits == 0 {
        Err(EndpointError::Unspecified)
    } else if bits >> 24 == 127 {
        Ok(address)
    } else {
        Err(EndpointError::NotLoopback)
    };
    assert_eq!(observed, expected);
    kani::cover!(port != 0 && bits >> 24 == 127);
    kani::cover!(port != 0 && bits == 0);
    kani::cover!(port == 0);
}

#[kani::proof]
fn ipv6_admission_uses_mapped_address_and_preserves_endpoint() {
    let bits: u128 = kani::any();
    let port: u16 = kani::any();
    let address = SocketAddr::from((Ipv6Addr::from(bits), port));
    let observed = BackendEndpoint::new(address).map(|endpoint| endpoint.address());
    let mapped = bits >> 32 == 0xffff;
    let embedded = bits as u32;
    let expected = if port == 0 {
        Err(EndpointError::ZeroPort)
    } else if bits == 0 || mapped && embedded == 0 {
        Err(EndpointError::Unspecified)
    } else if bits == 1 || mapped && embedded >> 24 == 127 {
        Ok(address)
    } else {
        Err(EndpointError::NotLoopback)
    };
    assert_eq!(observed, expected);
    kani::cover!(port != 0 && bits == 1);
    kani::cover!(port != 0 && mapped && embedded >> 24 == 127);
    kani::cover!(port != 0 && mapped && embedded != 0 && embedded >> 24 != 127);
}

#[path = "../../../crates/tunnel-cua/src/lease.rs"]
mod lease;
#[path = "../../../crates/tunnel-cua/src/operation.rs"]
mod operation;
#[path = "../../../crates/tunnel-cua/src/residue.rs"]
mod residue;

use operation::Operation;
use residue::{RESTART_RESIDUE, interruption_residue};

#[kani::proof]
fn prior_input_covers_each_interruption() {
    let index: usize = kani::any();
    kani::assume(index < Operation::ALL.len());
    let action = Operation::ALL[index];
    let possible = interruption_residue(action);
    use Operation::*;
    assert_eq!(
        possible.pointer_button_may_be_down(),
        matches!(action, Click | DoubleClick | Drag)
    );
    assert_eq!(
        possible.key_may_be_held(),
        matches!(action, PressKey | Hotkey)
    );
    assert_eq!(
        possible.effect_may_be_partial(),
        matches!(action, Drag | Scroll | TypeText)
    );
    assert_eq!(RESTART_RESIDUE.union(possible), RESTART_RESIDUE);
    kani::cover!(matches!(action, Capture) && possible.is_empty());
    kani::cover!(matches!(action, Move) && possible.is_empty());
    kani::cover!(possible.pointer_button_may_be_down() && possible.effect_may_be_partial());
    kani::cover!(possible.key_may_be_held());
    kani::cover!(possible.effect_may_be_partial() && !possible.pointer_button_may_be_down());
}

#[kani::proof]
#[kani::unwind(2)]
fn a_new_grant_cannot_assume_an_empty_desktop() {
    let mut registry = lease::InputLeases::new();
    let holder = lease::SessionId::new(kani::any());
    let revision = lease::GrantRevision::new(kani::any());
    let target = lease::TargetSession::new("x");
    let grant = registry.acquire(&target, holder, revision).unwrap();
    let warning = grant.prior_input_residue();
    assert!(warning.pointer_button_may_be_down());
    assert!(warning.key_may_be_held());
    assert!(warning.effect_may_be_partial());
    assert_eq!(grant.grant_revision(), revision);
    kani::cover!(warning.key_may_be_held() && revision == lease::GrantRevision::new(0));
    kani::cover!(
        warning.effect_may_be_partial() && revision == lease::GrantRevision::new(u64::MAX)
    );
}
