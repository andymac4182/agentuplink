use super::*;

#[kani::proof]
#[kani::unwind(10)]
fn twin_script_fallback() {
    let mut digits = [0; 20];
    let mut call =
        Call::<&[u8], &[u8]>::new(Script::new(b"name", b"source"), &[], &[], &mut digits);
    assert!(call.header[0] == b"EVALSHA" && call.header[1] == b"name");
    let choice: u8 = kani::any();
    let result = match choice {
        0 => Ok(()),
        1 => Err(Error::NotDispatched),
        2 => Err(Error::OutcomeUnknown),
        3 => Err(Error::Server("NOSCRIPT".into())),
        _ => Err(Error::Server("BUSY".into())),
    };
    let again = call.use_source(&result);
    assert!(
        again == (choice == 3),
        "only a server cache miss allows fallback"
    );
    if again {
        assert!(call.header[0] == b"EVAL" && call.header[1] == b"source");
        assert!(
            !call.use_source(&result),
            "second fallback would replay source"
        );
    } else {
        assert!(call.header[0] == b"EVALSHA" && call.header[1] == b"name");
    }
    kani::cover!(again, "server cache miss");
    kani::cover!(choice == 2 && !again, "uncertain result");
}
