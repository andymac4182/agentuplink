# Filesystem core

Kani compiles the production `capability.rs` and `limits.rs` through Rust path
attributes. It checks the primitive authorization conjunction over symbolic
grants and features, that advertised operations require every composing
primitive, the read-only summary, and that a successful limit negotiation
cannot increase its selected field.

Lean proves the grant conjunction, strengthening, and limit reduction
properties. The Lean model and Rust assertions are separate statements; the
runner does not prove a translation between them.

This suite does not establish path parsing or OS confinement, identity or link
policy. In particular, the host filesystem and arbitrary UTF-8 path behavior
remain outside Kani's scope here.
