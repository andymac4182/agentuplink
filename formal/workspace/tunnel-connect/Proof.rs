#[path = "../../../crates/tunnel-connect/src/request/form.rs"]
mod form;

use form::{Form, Upgrade, upgrade_form};

#[kani::proof]
#[kani::unwind(4)]
fn upgrade_requires_the_carrier_method_and_token() {
    let extended: bool = kani::any();
    let connect: bool = kani::any();
    let get: bool = kani::any();
    let connection_upgrade: bool = kani::any();
    let websocket: bool = kani::any();
    let capsules: bool = kani::any();

    let carrier = if extended {
        Upgrade::Extended { connect }
    } else {
        Upgrade::Legacy {
            get,
            connection_upgrade,
        }
    };
    let selected = upgrade_form(carrier, |form| match form {
        Form::Classic => panic!("classic CONNECT is not an upgrade"),
        Form::WebSocket => websocket,
        Form::Capsules => capsules,
    });
    let enabled = if extended {
        connect
    } else {
        get && connection_upgrade
    };

    assert_eq!(selected == Some(Form::WebSocket), enabled && websocket);
    assert_eq!(
        selected == Some(Form::Capsules),
        enabled && !websocket && capsules
    );
    assert_eq!(selected.is_none(), !enabled || !(websocket || capsules));

    kani::cover!(extended && !connect && websocket && selected.is_none());
    kani::cover!(!extended && get && !connection_upgrade && capsules && selected.is_none());
    kani::cover!(extended && selected == Some(Form::Capsules));
    kani::cover!(!extended && websocket && capsules && selected == Some(Form::WebSocket));
    kani::cover!(enabled && !websocket && !capsules && selected.is_none());
}
