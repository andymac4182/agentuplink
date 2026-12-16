//! Use the controlling terminal even when the launcher arrived on stdin.
//! A cancelled read drops the guard and restores the original echo settings.

use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
    time::Duration,
};
use zeroize::Zeroizing;

struct HiddenInput {
    terminal: File,
    original: Termios,
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.terminal, OptionalActions::Flush, &self.original);
        eprintln!();
    }
}

pub(super) async fn invitation() -> Result<Zeroizing<String>, &'static str> {
    const NO_TTY: &str = "Open a local terminal to enter the one-time invitation.";
    let terminal = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open("/dev/tty")
        .map_err(|_| NO_TTY)?;
    let original = tcgetattr(&terminal).map_err(|_| NO_TTY)?;
    let mut hidden = original.clone();
    hidden
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ECHONL);
    hidden.local_modes.insert(LocalModes::ICANON);
    tcsetattr(&terminal, OptionalActions::Flush, &hidden).map_err(|_| NO_TTY)?;
    let mut input = HiddenInput { terminal, original };
    eprint!("One-time invitation (hidden): ");
    let mut buf = Zeroizing::new([0_u8; 64]);
    loop {
        // A canonical terminal yields a whole line on Return. Nonblocking
        // reads make the prompt cancellable without a blocked stdin task.
        let n = match input.terminal.read(&mut buf[..]) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(_) => return Err(NO_TTY),
        };
        let text = std::str::from_utf8(&buf[..n])
            .ok()
            .and_then(|line| line.strip_suffix('\n'))
            .ok_or("Enter only the invitation from the admin, then press Return.")?;
        return Ok(Zeroizing::new(text.trim().to_owned()));
    }
}
