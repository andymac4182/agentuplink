#[path = "../../../crates/tunnel-sealed/src/packed/window.rs"]
mod window;

use window::{MAX_WINDOW_LOG, WINDOW_LOG, window_log};

#[kani::proof]
fn compression_window_covers_small_bodies_within_its_memory_limit() {
    let length: Option<u64> = kani::any();
    let selected = window_log(length);
    assert!((10..=18).contains(&selected));
    assert!(selected <= MAX_WINDOW_LOG);

    if let Some(length) = length {
        if length <= 1 << WINDOW_LOG {
            assert!(length <= 1 << selected);
            if selected > 10 {
                assert!(length > 1 << (selected - 1));
            }
        } else {
            assert_eq!(selected, WINDOW_LOG);
        }
    } else {
        assert_eq!(selected, WINDOW_LOG);
    }

    kani::cover!(length == Some(1 << 10) && selected == 10);
    kani::cover!(length == Some((1 << 10) + 1) && selected == 11);
    kani::cover!(length == Some(u64::MAX) && selected == WINDOW_LOG);
    kani::cover!(length.is_none() && selected == WINDOW_LOG);
}
