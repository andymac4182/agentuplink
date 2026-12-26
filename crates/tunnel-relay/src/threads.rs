//! How many threads a relay runs on (M6-C970).
//!
//! A small call passes about 25 times between the task that owns every
//! session and the tasks of its two connections. On threads of different
//! runtimes each of these passes wakes a sleeping thread, and that was up to
//! two fifths of the processor time of a relay that isn't full. So everything
//! shares one runtime, and on one processor that runtime has one thread and
//! no scheduler that would share work with others.
//!
//! Handshakes share it too. On threads of their own, thousands of them ran as
//! fast as the system let them, and all that a join needs after its handshake
//! piled up in front of the calls. In one queue they hold each other back.

use std::{env, io, thread};

use tokio::runtime::{Builder, Runtime};

/// How many processors this relay may use: those of the computer, less what
/// a container's limit or the process's affinity takes away. The variable
/// that tokio itself reads counts first.
#[must_use]
pub fn processors() -> usize {
    asked(env::var("TOKIO_WORKER_THREADS").ok().as_deref())
        .or_else(|| thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
}

fn asked(variable: Option<&str>) -> Option<usize> {
    variable?.trim().parse().ok().filter(|count| *count > 0)
}

/// The runtime for so many processors.
///
/// # Errors
/// When the system starts no more threads.
pub fn runtime(processors: usize) -> io::Result<Runtime> {
    if processors == 1 {
        return Builder::new_current_thread().enable_all().build();
    }
    Builder::new_multi_thread()
        .worker_threads(processors)
        .enable_all()
        .build()
}

#[cfg(test)]
mod tests {
    use tokio::runtime::RuntimeFlavor;

    use super::*;

    #[test]
    fn a_runtime_has_as_many_threads_as_processors() {
        for (processors, flavor) in [
            (1, RuntimeFlavor::CurrentThread),
            (2, RuntimeFlavor::MultiThread),
        ] {
            let runtime = runtime(processors).expect("a runtime");
            assert_eq!(runtime.handle().runtime_flavor(), flavor);
            assert_eq!(runtime.metrics().num_workers(), processors);
        }
    }

    #[test]
    fn a_number_that_makes_no_sense_is_not_taken() {
        for (variable, expected) in [
            (Some("3"), Some(3)),
            (Some(" 1 "), Some(1)),
            (Some("0"), None),
            (Some("many"), None),
            (Some(""), None),
            (None, None),
        ] {
            assert_eq!(asked(variable), expected, "{variable:?}");
        }
    }
}
