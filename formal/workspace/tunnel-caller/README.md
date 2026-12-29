# Tunnel caller fixed service paths

The suite compiles `crates/tunnel-caller/src/service_route.rs` directly. The
production `Caller::service_url` still rejects nil device and service UUIDs,
then uses this module to build the fixed path before adding the configured
HTTPS origin. Kani chooses each of the four route variants and checks the
production suffix tag selector. Lean proves the tag-to-text mapping, fixed
prefix and each complete path template. Kani does not model Rust's `format!`
allocation and display implementation used to assemble the final string.

The suite does not prove UUID formatting or nil checks, origin validation,
query handling, HTTP request preparation, or network behavior. It proves only
the route path assembled from already validated identifier display values.
