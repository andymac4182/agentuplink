# Offline preflight for one healthy shard

The [preflight](../scripts/check-shard-topology.py) checks whether three synthetic
relay histories describe the same trial. It reads one JSON object from stdin,
opens no connections and reports no names, addresses or supplied identifiers.
**Every report has `production_pass: false`.** A consistent fixture proves
neither physical separation nor capacity.

## Try the two-second fixture

```sh
python3 -I -B scripts/test_shard_topology.py -v
python3 -I -B scripts/test_shard_topology.py --example | python3 -I -B scripts/check-shard-topology.py --seconds 2
```

The [example](../scripts/test_shard_topology.py) declares three exits per relay
and offsets of −2, 0 and +3 ms. The largest pairwise skew is 5 ms. Adding
`--max-skew-ms 5` to the check accepts that fixture. With `--max-skew-ms 4` it
exits 1. Without an explicit budget the check reports skew only.

| Exit | Meaning |
|---|---|
| 0 | The declarations are consistent. No capacity verdict. |
| 1 | A binding, time, requested duration or explicit skew budget disagrees. |
| 2 | Invalid arguments or malformed input, including duplicate keys or extra fields. |
| 3 | Missing fields, boundaries, relays or session history. |

## Input

Use only synthetic integer aliases. A number has meaning only within its own
field. Assign the same alias to the same entity across **all** rows. The
preflight cannot detect two aliases for one physical machine. No inventory,
connection details, credentials, paths, payloads or operator assertions belong
in this document.

* Supply `schema` 1, `profile` `echo`, `start_ms` on the trial clock and `seconds`
  matching the independently requested duration. The 2–60 second range follows
  the [existing capacity checker at 44ddfeef](https://github.com/andymac4182/agentuplink/blob/44ddfeef99670559389b900518109e1c9e2c7bff/scripts/check-shard-capacity.py).
* `boundaries` contains one three-row array per second boundary, including
  the final end. Each contains `relay` 0, 1 and 2 once, in any order.
  All rows agree on `trial`, `shard`, `deployment`, `incarnation`, `redis`,
  `redis_run` and `redis_namespace`. These distinguish a shared primary from
  its process lifetime and catalog. Each relay keeps its own distinct
  `host`, `node` and `boot` throughout. See [cluster identity](cluster.md#identity-types-and-ownership).
* For boundary `i`, local `at_ms` minus signed `offset_ms` must equal
  `start_ms + 1000 * i`. Each local clock must advance. Skew is the largest
  difference between any two offsets at the same boundary. A generous
  budget cannot excuse a shifted second. Offsets are supplied, never measured.
* `live_min` contains one triple per full second in relay order. Use a
  minimum from complete session history for each half-open interval. Use
  `null` if unknown. Zero is a known count. This checks coverage and type
  only. It cannot establish the source of a minimum or enforce a traffic
  floor. All numbers are unsigned 64-bit integers except signed offsets.

Keep the topology input separate from the [capacity checker's JSONL receipts](https://github.com/andymac4182/agentuplink/blob/44ddfeef99670559389b900518109e1c9e2c7bff/docs/shard-capacity.md).
Use the same relay indices, profile and window. Neither tool binds the two
files or proves freshness. A consistent timeline cannot promote loopback.

## Route to a physical measurement

This proposed measurement on authorized hardware still needs a way to attach
to an existing synthetic shard. At `0dea8f96`, `relay_groups/shard.rs` requires
locally managed services and `relay_groups/exits.rs` reduces fixed destinations
to ports. A future measurement path must preserve the full device and consumer
TLS identities and read each relay's private metrics independently, leaving
service setup and teardown outside the measurement.

1. Independently establish three distinct physical relay hosts in one
   [shard](shards.md) and a single shared Redis primary. Bind the trial to
   observed node, boot, deployment, catalog and primary identities. Keep the
   [authority separate from relay hosts](operator.md#33-a-cluster). Record
   other role placement and [resource limits](relay-capacity.md#settings-for-20000-exits)
   including generator ports, descriptors, CPU, memory, network and Redis persistence.
2. Use one controller clock, fixed WebSocket exit placement and separately
   attributable ingress on each relay. After ramp and three seconds of warmup,
   observe **20 common full seconds**. For this profile schedule 1,100 offers/s
   per ingress, selecting a random exit and pinning its device and service for
   each bodyless TLS HTTP/1.1 GET. Count only timely HTTP 200 completions with
   an exact path echo and one matching independent origin receipt. Include
   dialing in the 15-second offer deadline. Give drain no timed credit.
3. In **each** second require at least **20,000 continuously live owned exits
   and 1,000 verified completions on each relay**, hence **60,000 and 3,000/s**
   together. The existing checker credits completions at ingress. Report
   observed owner separately and count each call once in the shard. Record
   offered, submitted, verified, lost, late, rejected,
   invalid, pending, in-flight and uncertain calls, plus per-relay and pooled
   p50/p95/p99 from individual verified latencies. Reconcile warmup through
   drain with independent attempt and write records. No silent retries or
   unaccounted writes.

Independent binding of identities and clocks, complete session histories,
observed owner attribution and attempt and write accounting remain open. The
opt-in sampler at `0dea8f96` counts admission-ready sessions and latches observed
changes. It can miss changes between observations. Neither sampled counts,
final snapshots, averages nor projections establish simultaneous physical capacity.
