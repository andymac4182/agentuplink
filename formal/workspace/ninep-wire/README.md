# `ninep-wire` formal coverage

This suite checks two invariants of the exact dependency-free implementation
included from `crates/ninep-wire/src/lib.rs`:

- A successful `Reader::raw` consumes exactly the requested number of bytes
  and leaves the cursor within the input. A failed read leaves both the
  cursor and remaining-byte count unchanged. Kani quantifies over a symbolic
  four-byte input, every valid starting offset, and every `usize` read count.
- `Writer::u32` writes all 32-bit values as four little-endian bytes, and
  `Reader::u32` reads those bytes back while consuming exactly four bytes.

`Proof.lean` proves the matching cursor transition for natural-number lengths:
successful reads stay in bounds, and a failed read does not advance the
cursor. Rust's checked addition and slice lookup make overflow and truncated
reads fail before the production cursor assignment.

## Bounds and correspondence

Kani uses the production `Reader` and `Writer` source through a relative
`#[path]` inclusion, without a copied codec or Cargo dependency staging. Its
crate-root prelude wrapper supplies the Rust 2024 prelude expected by the
workspace source when it is compiled as a standalone Kani input. The
`raw` harness has a fixed four-byte input and no loops; the `u32` harness
exercises the exact four-byte production writer and reader with one Kani job
and unwind bound 8. The Lean model uses unbounded natural numbers and the
constructor invariant `offset <= input length`; it does not model machine
integer overflow or prove the Rust compiler's slice implementation. Because
`#![no_std]` is a crate-root attribute and this source is included as a module
under the standalone harness, the Kani result does not prove the production
crate's no-std build boundary.

This suite does not cover 9P message framing, UTF-8 validation, `msize`
negotiation, tags/fids, record reassembly, or any filesystem session state.
It also does not establish that the wider `tunnel-fs-ninep` crate satisfies
its filesystem API contract.

## Local evidence

Kani 0.69.0 with CBMC 6.11.0 passed both harnesses, with both cover sites
reached and zero failed checks. The longest harness took 15.27 seconds. Lean
4.22.0 accepted both named theorems.

## Run

From the repository root, the workspace formal runner should run:

```sh
kani-driver formal/workspace/ninep-wire/Proof.rs --target-dir "$CARGO_TARGET_DIR" -j 1
lean formal/workspace/ninep-wire/Proof.lean
```

The solver target is private and should be removed after verification.
