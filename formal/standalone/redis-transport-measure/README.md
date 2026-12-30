# `redis-transport-measure` formal coverage

Kani path-imports the measurement package's dependency-free `lookup_counts.rs`
module. `lookup_counts` is called by the real MGET fixture builder:
it counts every requested slot, including null results, while counting payload
bytes only for hits. The harness quantifies over key, hit, and payload widths
from 0 through 255 with `hits <= keys`, covers empty, all-missing, all-found,
and mixed replies, and checks the fixture's odd 257-key half-hit boundary
(129 values × 256 bytes = 33,024 bytes).

Lean proves the symbolic counting bounds. Only the count formula is extracted
from the fixture builder; `Case`, its public path, fixture definitions, wire
bytes, and reply traversal code stay in place.

The proof does not run `Case::all`, parse RESP, inspect adapter reply trees,
prove allocation ceilings, or establish Redis, TLS, or network behavior. The
byte-bound theorem assumes the Kani harness's `hits <= keys` precondition;
production MGET fixture construction supplies hits by filtering its key range.
