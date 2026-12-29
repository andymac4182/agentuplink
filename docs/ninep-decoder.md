# CPU cost of a 9P frame

The relay and device use the incremental decoder in `tunnel-fs-ninep`.
It checks the size prefix before consuming the body. If the input already
contains that body, the decoder can pass its slice to the parser and leave
the next frame untouched. It reserves a staging vector only if a body
arrives in pieces. The decoded message still owns its data.

This complements the [mount-rs 9P read buffer change](https://github.com/andymac4182/mount-rs/commit/5b97cd436ffefc5c48ec27d9c220793eadb12d9a).
The two servers use different framing code. These measurements cover
parsing and message validation in one process, excluding sockets, TLS,
filesystem dispatch and scheduling between peers.

## Measurements on 30 December 2026

[Ten alternating pairs per case](ninep-decoder-cpu.csv) compared
`2cd347a5` with the direct decoder on a shared Apple Silicon Mac. Each
process decoded the same frame repeatedly, verified the decoded value
and checked that it consumed all input. CPU includes verification,
deallocation and process startup. Percentages are medians of within-pair
changes, computed before rounding.

| Input | Before ns/frame | Direct ns/frame | Paired CPU change |
| --- | ---: | ---: | ---: |
| GETATTR, contiguous | 64.34 | 37.54 | −43.06% |
| 4 KiB read reply, contiguous | 358.72 | 260.76 | −26.81% |
| Same reply split after the size prefix | 346.51 | 267.69 | −22.89% |
| Same reply split inside the body at byte 100 | 353.05 | 352.41 | +0.35% |

The first three cases used less CPU in all ten pairs. The split-body
case still needs the staging copy. Its small median change and mixed
results do not establish a speedup.

## Reproduce

Use the same [probe](ninep-decoder-probe.rs) for both versions. With
Rust 1.100.1, run the following from each repository root, setting
`out` to a separate empty directory and `probe` to the absolute path to
the probe. These three libraries use only each other and the standard
library, so this isolated comparison needs no dependency resolution.

```sh
for name in ninep-wire tunnel-fs-core; do
  crate=$(echo "$name" | tr - _)
  rustc --edition 2024 -O --crate-type lib --crate-name "$crate" \
    "crates/$name/src/lib.rs" -o "$out/lib$crate.rlib"
done
rustc --edition 2024 -O --crate-type lib --crate-name tunnel_fs_ninep \
  crates/tunnel-fs-ninep/src/lib.rs --extern ninep_wire="$out/libninep_wire.rlib" \
  --extern tunnel_fs_core="$out/libtunnel_fs_core.rlib" -o "$out/libcodec.rlib"
rustc --edition 2024 -O "$probe" -L dependency="$out" \
  --extern tunnel_fs_ninep="$out/libcodec.rlib" -o "$out/probe"
```

Pass one of `metadata`, `read`, `prefix` or `partial` to each binary.
Run one process at a time and reverse the order on every second pair.
Measure child user plus system CPU time with `getrusage(RUSAGE_CHILDREN)`
before and after each invocation. Divide the difference by 2,000,000
frames for metadata or 500,000 for each read case.
