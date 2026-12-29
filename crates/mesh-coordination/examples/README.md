# Coordination examples

`redis_restart_qualification` is the process-restart and durable-state
qualification runner. It requires the opt-in `redis` feature, `redis-server` on
`PATH`, a POSIX host and a private scratch directory. The shared supervisor
starts and cleans up its own temporary Redis processes; do not launch this
example directly against a shared Redis service.

Use the [durable Redis restart guide](../../../docs/mesh-qualification.md#durable-redis-restart-qualification)
for the locked build and supervised runner commands, JSONL evidence format and
cleanup behavior.

The downstream two-instance cache fill runner is
[`redis_singleflight`](../../mesh-cache-distributed/examples/redis_singleflight.rs).
Its feature selection and disposable loopback Redis command are in the
[cache example guide](../../mesh-cache-distributed/examples/README.md).
