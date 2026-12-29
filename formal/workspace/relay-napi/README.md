# Relay N-API request version mapping

The suite compiles the pure production classifier at
`crates/relay-napi/src/request_version.rs` directly. The relay's request
adapter maps its three results one-to-one to `http::Version::{HTTP_10,
HTTP_11,HTTP_2}` before building an HTTP request. Kani symbolically checks all
five classified input categories and checks known Node spellings, an absent
value and representative unrecognized spellings. Lean proves that every
string other than the two explicit matches takes the HTTP/1.1 fallback; Kani
does not quantify over arbitrary string contents.

The suite does not model the Node HTTP parser, N-API conversion, or Axum route
policy. In particular, it proves the version classification and not the
end-to-end requirement that an ACP route accepts only HTTP/2.
