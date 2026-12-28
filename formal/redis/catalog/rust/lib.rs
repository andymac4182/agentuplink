#![forbid(unsafe_code)]

// Cargo checks the empty non-test library too. Only the two test modes use
// these private items.
#[cfg(any(test, kani))]
mod batch {
    include!("fixture.rs");
    #[cfg(test)]
    include!("runtime.rs");
    include!("production.rs");

    #[cfg(kani)]
    mod proofs {
        use super::*;
        include!("proofs.rs");
        mod fifo {
            include!("fifo.rs");
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        include!("tests.rs");
    }
}
