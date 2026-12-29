# Public tenant DNS labels

Lean proves the length budget for combining an address with a tenant and
shows that accepted tenants exclude reserved names and the separator.
Kani compiles the tenant-label validator used by public configuration
and checks the alphabet, hyphen boundaries and separator for arbitrary
eight-byte strings. A second harness tests reserved names and every
length through 64 with an otherwise valid string. The source check binds the address-length premise
to the production catalog constant.

This suite covers label eligibility. Routing tests exercise HTTP host
parsing, address selection and tenant lookup against these names.
