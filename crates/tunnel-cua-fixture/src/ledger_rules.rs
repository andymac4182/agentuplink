//! Synthetic effect accounting rules for the fixture ledger.

/// How many clicks one backend command performs.
///
/// **Read from the command name, at the fixture, at the moment the command is
/// accepted.** A `double_click` is two clicks delivered by one command, which
/// is precisely the case a counter of dispatches gets wrong.
#[must_use]
pub fn pointer_clicks_for(command: &str) -> u32 {
    match command {
        "left_click" | "right_click" => 1,
        "double_click" => 2,
        _ => 0,
    }
}
