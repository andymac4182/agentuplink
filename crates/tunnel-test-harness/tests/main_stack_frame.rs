//! The harness's `main` must not put its scenario futures in its own stack
//! frame.
//!
//! `main` is one `match` over about eighty commands.  In an unoptimised
//! build every future an `async` body creates gets a slot in that body's
//! frame whether or not its arm runs, so the frame was the sum of all of
//! them: 6388 KiB of the 8160 KiB main-thread stack on macOS arm64, read
//! from the function prologue of the build that aborted `verify-m2-faults`
//! with a stack overflow.  The arms now build their futures through
//! `boxed` (see `src/main.rs`).
//!
//! The frame is allocated when `main`'s body is first polled, whichever
//! command was asked for, so `--help` is enough to measure it: run the real
//! binary with the main-thread stack limited and require it to answer.  An
//! arm added without `boxed` whose future is large, or `boxed` inlined
//! again, takes the frame back over the limit and the process aborts.
//! Before the fix the same command aborted at 1024, 4096 and 6144 KiB and
//! first answered at 7168 KiB.

#![cfg(unix)]

use std::process::Command;

/// The main-thread stack the harness's `--help` must fit in.  After the fix
/// it fits in a quarter of this (see docs/testing.md for the measured
/// figures); the limit leaves room for the frames of the runtime itself and
/// is an eighth of the default stack, so the deepest gate keeps megabytes.
const MAIN_STACK_KIB: u32 = 1024;

fn limited(script: &str) -> std::process::Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -s {MAIN_STACK_KIB} && {script}"))
        .arg(env!("CARGO_BIN_EXE_tunnel-test-harness"))
        .output()
        .expect("run sh")
}

#[test]
fn harness_main_answers_inside_a_small_main_thread_stack() {
    // Control: the limit is the one the child process gets.
    let reported = limited("ulimit -s");
    assert_eq!(
        String::from_utf8_lossy(&reported.stdout).trim(),
        MAIN_STACK_KIB.to_string(),
        "control: the shell did not apply the stack limit"
    );

    let help = limited("exec \"$0\" --help");
    let stderr = String::from_utf8_lossy(&help.stderr);
    assert!(
        help.status.success(),
        "the harness did not answer --help inside a {MAIN_STACK_KIB} KiB main-thread stack \
         ({}): its `main` frame has grown; build each command's future through `boxed`\n{stderr}",
        help.status
    );
    assert!(
        String::from_utf8_lossy(&help.stdout).contains("Usage: tunnel-test-harness"),
        "control: --help printed no usage"
    );
}
