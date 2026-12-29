#[path = "../../../crates/tunnel-cua-fixture/src/fault.rs"]
mod fault;
#[path = "../../../crates/tunnel-cua-fixture/src/ledger_rules.rs"]
mod ledger_rules;

use fault::Fault;
use ledger_rules::pointer_clicks_for;

#[kani::proof]
#[kani::unwind(4)]
fn fault_words_round_trip_without_changing_dispatch_boundary() {
    let tag: u8 = kani::any();
    let status: u16 = kani::any();
    let fault = match tag % 9 {
        0 => Fault::None,
        1 => Fault::SuccessFalse,
        2 => Fault::TruncateAfterLedger,
        3 => Fault::DropAfterLedger,
        4 => Fault::PreDispatchRejection { status },
        5 => Fault::Unavailable,
        6 => Fault::SuccessAbsent,
        7 => Fault::HangAfterLedger,
        _ => Fault::ResultOverridesEnvelope,
    };
    let decoded = Fault::decode(fault.encode());
    assert!(decoded == fault);
    assert!(decoded.rejection_status() == fault.rejection_status());

    kani::cover!(tag % 9 == 0);
    kani::cover!(tag % 9 == 1);
    kani::cover!(tag % 9 == 2);
    kani::cover!(tag % 9 == 3);
    kani::cover!(tag % 9 == 4);
    kani::cover!(tag % 9 == 5);
    kani::cover!(tag % 9 == 6);
    kani::cover!(tag % 9 == 7);
    kani::cover!(tag % 9 == 8);
    kani::cover!(matches!(fault, Fault::PreDispatchRejection { status: 0 }));
    kani::cover!(matches!(
        fault,
        Fault::PreDispatchRejection { status: u16::MAX }
    ));
}

#[kani::proof]
#[kani::unwind(4)]
fn arbitrary_fault_words_classify_ledger_boundary() {
    let word: u32 = kani::any();
    let fault = Fault::decode(word);
    let is_pre_dispatch = matches!(
        fault,
        Fault::PreDispatchRejection { .. } | Fault::Unavailable
    );
    assert!(fault.rejection_status().is_some() == is_pre_dispatch);
    match fault {
        Fault::PreDispatchRejection { status } => {
            assert!(fault.rejection_status() == Some(status));
        }
        Fault::Unavailable => assert!(fault.rejection_status() == Some(503)),
        _ => assert!(fault.rejection_status() == None),
    }

    kani::cover!(word & 0xFF == 4 && word >> 8 == 0);
    kani::cover!(word & 0xFF == 4 && word >> 8 == u16::MAX as u32);
    kani::cover!(word & 0xFF == 4 && word >> 8 > u16::MAX as u32);
    kani::cover!(word & 0xFF == 5);
    kani::cover!(word & 0xFF != 4 && word & 0xFF != 5);
}

#[kani::proof]
#[kani::unwind(16)]
fn single_commands_count_effects_not_dispatches() {
    let tag: u8 = kani::any();
    let command = match tag % 5 {
        0 => "left_click",
        1 => "right_click",
        2 => "double_click",
        3 => "screenshot",
        _ => "unknown",
    };
    let clicks = pointer_clicks_for(command);
    let expected = match tag % 5 {
        0 | 1 => 1,
        2 => 2,
        _ => 0,
    };
    assert!(clicks == expected);

    kani::cover!(tag % 5 == 0);
    kani::cover!(tag % 5 == 1);
    kani::cover!(tag % 5 == 2);
    kani::cover!(tag % 5 == 3);
    kani::cover!(tag % 5 == 4);
}
