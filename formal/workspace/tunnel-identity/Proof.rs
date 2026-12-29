#[path = "../../../crates/tunnel-identity/src/tls/role.rs"]
mod role;

use role::RoleRef;

#[kani::proof]
#[kani::unwind(9)]
fn exactly_one_nonempty_uri_role_is_required() {
    let entries: [u8; 3] = kani::any();
    kani::assume(entries.iter().all(|&entry| entry < 6));

    let candidates = entries.into_iter().filter_map(|entry| match entry {
        0 | 1 => None,
        2 => Some(RoleRef::Device("desktop")),
        3 => Some(RoleRef::Peer("relay")),
        4 => Some(RoleRef::Device("")),
        _ => Some(RoleRef::Peer("")),
    });
    let role = role::unique(candidates);
    let device = entries.iter().filter(|&&entry| entry == 2).count();
    let peer = entries.iter().filter(|&&entry| entry == 3).count();
    let empty = entries.iter().any(|&entry| entry >= 4);
    assert_eq!(role.is_ok(), !empty && device + peer == 1);
    assert_eq!(
        role == Ok(RoleRef::Device("desktop")),
        !empty && device == 1 && peer == 0
    );
    assert_eq!(
        role == Ok(RoleRef::Peer("relay")),
        !empty && peer == 1 && device == 0
    );
    kani::cover!(role == Ok(RoleRef::Device("desktop")));
    kani::cover!(role == Ok(RoleRef::Peer("relay")));
    kani::cover!(role.is_err() && empty && device == 1);
    kani::cover!(role.is_err() && device == 1 && peer == 1);
    kani::cover!(role.is_err() && !empty && device + peer == 0);
}
