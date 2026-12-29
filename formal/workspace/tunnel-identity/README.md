# TLS certificate role metadata

Lean proves that a role requires exactly one nonempty role marker. Kani runs
the production role selection over all triples of role candidates, including
entries omitted by URI classification, both recognised roles, and an empty
identifier for each role. It checks failure on missing, conflicting or empty
markers and preserves the identifier and role on success.

The tests in the crate cover certificate parsing and URI classification. This suite checks
role metadata classification for an already parsed leaf certificate.
