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
