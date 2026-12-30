# Measure the HTTP proxy on one disposable EC2 host

Use this run to reproduce [the capacity checks](http-load.md#check-1000-successful-requests-per-second-per-exit)
on Linux ARM64. The caller, TLS Redis, one relay, two exits and two origins
share one Graviton host. All test traffic stays on loopback. The
caller uses HTTP/2 over TLS. Each exit opens a control socket and a data
socket with direct hybrid TLS 1.3 and ML-DSA-65 mutual authentication.

This measures a shared host. CloudFront, managed Valkey, the public internet,
the optional Envoy exchange and a second availability zone are outside this
measurement. Use the [shared demo checks](http-load.md#run-the-shared-aws-and-laptop-checks)
for connectivity and edge certificate checks. Never point the capacity test at a live deployment.

## Prepare before starting the clock

1. Pin one source revision and [verify its Linux ARM64 release](aws-http-production.md#verify-the-linux-archive).
   Record the archive SHA-256 and each binary SHA-256 from the verified archive.
   Use the scripts, examples and deployment files from the same revision.
2. Review [the CloudFormation template](../deploy/aws/http-load.yaml).
   Use an existing VPC and a public subnet in the same VPC that assigns a
   public IPv4 address and routes outbound traffic through an internet gateway.
   Check instance availability, the account's logging configuration and billing.
   The template creates one On-Demand host, one encrypted 16 GiB (default)
   gp3 root volume, a security group, a temporary instance profile, a role
   and a policy for Systems Manager. EC2, the address and storage incur charges.
   The `InstanceType` parameter defaults to `c8g.4xlarge` (16 cores).
   Choose `c8g.16xlarge` (64 cores) explicitly to investigate CPU contention.
   Check quota, availability and hourly price for that size first. More
   cores leave per-stream credit and the number of data sockets unchanged.
   For a separately budgeted three-hour fleet test with a local build,
   use `RootVolumeGiB=32` and `ShutdownMinutes=165` on a **new** stack.
   Keep the defaults of 16 GiB and 51 minutes for a one-hour run.
   Never rely on a stack update to reschedule shutdown.
3. Validate the template and review a CREATE change set with `CAPABILITY_IAM`.
   The role, session and data do not need access to the demo account's
   application resources. The caller operating the stack needs permission to
   manage these temporary resources and run Systems Manager commands.

Three AWS Guard controls need review for this short-lived fixture.

| Control | Reason and alternative |
| --- | --- |
| `EC2_SECURITY_GROUP_EGRESS_OPEN_TO_WORLD_RULE` | HTTPS egress to rotating package mirrors, GitHub and Systems Manager uses `0.0.0.0/0`. There are no incoming rules or SSH key. In a restricted VPC use approved mirrors and endpoint security groups, and remove the public IPv4 requirement. |
| `IAM_POLICYDOCUMENT_NO_WILDCARD_RESOURCE` | The four [Systems Manager message channel actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonmessagegatewayservice.html) have no resource ARN. Only those actions use `Resource: '*'`, limited to the stack region. The heartbeat is scoped to instances in the account and region. Delete the role after the run. |
| `EC2_INSTANCE_DETAILED_MONITORING_ENABLED` | The short test uses local process samples. Set `Monitoring: true` if detailed CloudWatch monitoring is required and budgeted. |

On 30 December 2026 UTC, CloudFormation validated the template from
`75ea9e812` in `us-east-1`. `cfn-lint` 1.64.0 reported no findings.
`cfn-guard` 3.4.0 with the
[AWS rule set](https://github.com/aws-cloudformation/aws-guard-rules-registry/tree/7f7340c26ae5d5e8874651dbffeb12e0e9f505b6/rules/aws)
reported 24 passes, 186 skips and the three failures above. The
five-resource CREATE change set was reviewed before execution. Guard's
nonzero result remains relevant when choosing whether to run this fixture.

## Start and verify the host

Execute the reviewed change set and record the EC2 launch time in UTC, the
instance ID, root volume ID, security group and IAM resources. Set a separate
operator deadline for cleanup. The host requests poweroff after the chosen
number of minutes from startup. Instance-initiated shutdown terminates the host and
deletes its disk. **The stack and its other resources still need deletion.**

Check that the instance has the expected architecture and size, no ingress
permissions, mandatory IMDSv2, an encrypted root volume with delete on
termination and an online Systems Manager agent. Through Run Command, check
the timer before installing anything.

```bash
test -f /run/agentuplink-shutdown-scheduled
shutdown --show
uname -m
nproc
```

If the timer or network checks fail, delete the stack immediately. Do not
open an inbound port for troubleshooting.

## Run as a dedicated unprivileged user

Use the Ubuntu ARM64 package repositories over HTTPS. Install the compiler
toolchain, Perl, Python 3.11 or newer, curl, Redis with TLS and matching
Linux perf tools. Leave the packaged Redis service stopped. On this fresh
host, the reviewed [Node installer](../deploy/aws/install-node-runtime.sh)
installs a digest-pinned Node 26 runtime under `/opt/agentuplink/runtime`.
Run the installer as root. Do not install application credentials or a
GitHub token. Check downloaded files against the preverified digests
before using them.

Before the CPU diagnostic, run the following check as the unprivileged
test user. A working `perf --version` alone does not establish that
sampling is available.

```bash
perf stat -e cpu-clock:u -- sleep 0.1
```

On the 64-core Ubuntu host the kernel-specific executable was
`/usr/lib/linux-tools/$(uname -r)/perf`. A directory in that path was
a symbolic link, so a recursive file search missed it. An administrator
provisioned a root-owned copy executable only by root and the dedicated
test group, with `CAP_PERFMON` for this disposable fixture. The test
user ran the check again with that directory first on its path.
Keep the system-wide policy unchanged. If profiling is unavailable,
record the missing samples and run the independent capacity checks.

From the checked source directory as the test user, with the two verified
executables in `$HOME/bin`, build a private OpenSSL and smoke-test the
fixture. The library path below applies to the test process tree only.

```bash
set -eu
umask 077
bash deploy/aws/build-openssl.sh "$HOME/openssl" 4
export PATH="$HOME/openssl/bin:/opt/agentuplink/runtime:$PATH"
export LD_LIBRARY_PATH="$HOME/openssl/lib"
python3 -I -B -c 'import ssl; print(ssl.OPENSSL_VERSION)'
python3 -I -B scripts/http-load.py local --bin-dir "$HOME/bin" \
  --connection h2 --steps 2 --requests 4 --warmup 2 --out "$HOME/smoke"
```

Confirm the smoke test passed. In the same environment allow at least 35
minutes for the three checks and report retrieval, plus separate cleanup
time. Start the group first. Keep the chosen generator count fixed when
comparing runs. Use one generator to reproduce the default, or try three
to measure the effect of sharing the work across caller threads.

On a host with Rust and a source checkout, the optional
[direct caller control](http-load.md#check-the-caller-without-the-tunnel)
takes about five additional minutes plus the release build. Run it
separately from the tunnel, only if the remaining test budget also
covers retrieval and teardown. The control measures total loopback
throughput and cannot substitute for the three checks.

```bash
for selector in group a b; do
  rc=0
  python3 -I -B scripts/http-load.py capacity --selector "$selector" \
    --bin-dir "$HOME/bin" --generator-workers 3 --out "$HOME/$selector" || rc=$?
  echo "$selector exit code $rc"
  test "$rc" -le 1 || exit "$rc"
done
```

A rate failure keeps its measured report. Inspect all failure classes before
continuing after any other failure. Keep diagnostics separate from
throughput runs. If Linux perf can sample these child processes, budget
about two additional minutes for the [CPU diagnostic](http-load.md#locate-cpu-and-allocation-costs).
Keep system-wide profiling settings unchanged. The malloc history
diagnostic runs on macOS.

```bash
for size in small medium upload download; do
  python3 -I -B scripts/http-load.py profile --mode cpu-path --payload "$size" \
    --bin-dir "$HOME/bin" --out "$HOME/cpu-$size"
done
python3 -I -B scripts/http-load-summary.py "$HOME" --cpu-path
```

The summary command also works on the four collected reports in
`cpu-small`, `cpu-medium`, `cpu-upload` and `cpu-download` on the operator's
machine. Check for all seven roles in each report. Compare the relay stage
times, Redis script work and sampled resident memory with the caller's
timeline and process CPU costs. The last table estimates concurrency,
CPU and payload bandwidth at the target rate. Use the separate 335-second
group check to measure sustained throughput. A failed profiler leaves its
diagnostic incomplete even when all receipts match. Use the
[timed request stages](http-load.md#follow-a-call-from-the-generator-to-the-origin-and-back)
to investigate delays on machines without perf. Include the same
`--bin-dir` in each command. Leave time to retrieve the reports and
delete the stack before the operator deadline.

### Check a mostly idle fleet

The [fleet exercise](exit-fleets.md#run-the-disposable-test) needs a
source checkout and the workspace Rust toolchain. The test-only SDK
worker ships as source. On the dedicated host, install the prerequisites
above and use the same revision for the two binaries, test worker and
scripts. In a private shell as the test user with the private OpenSSL
and Node runtime on the path, start with the 128-exit group check in
that guide. Confirm the pinned commit and save the build identifiers.

```bash
git rev-parse HEAD
rustc --version
sha256sum target/release/tunnel-{relay,exit-node} target/release/examples/http_fleet
```

Then follow the guide's descriptor, memory and port preflight. Use the
20,000-exit command in an isolated process restricted to loopback.
The relay needs 40,000 steady WebSockets for that population.
Run the individual exit and the group sequentially, with separate output
directories. Keep time for setup, the ramp, rechecking owners, draining
the fixture and deleting the stack. Each run spends at least 515 seconds
in timed traffic alone. With a ramp of 150 exits per second, allow at
least another 134 seconds to establish the sessions.

Check that every ownership checkpoint passed and that the independently
counted TCP connections are within the expected range. Compare local
admission permits, attached carriers and reserved slots using the
[fleet diagnostics](exit-fleets.md#locate-pressure-while-requests-are-running). Keep the reports even when a
rate threshold failed. These runs test one rotation during small requests
and reuse the same connections for the other sizes. Use the separate
capacity suite to exercise a full rotation for each size.

The [20,000-exit measurement](exit-fleets.md#20000-online-exits-on-ec2)
used a 131,072 descriptor limit, 32 GiB gp3 root volume and a 64-core
host. The pinned run took about 12 minutes including setup. Keep Redis
on the intended disk with its normal persistence settings. A memory
filesystem can conceal missed lease deadlines during the ramp. Monitor
the peak confirmed lease age, queue size and disk sync latency while
connections are opening.

### Compare HTTP windows separately

The optional [window comparison](http-load.md#measure-larger-http-windows)
uses a fresh local fixture for each setting, including simulated tunnel
delay. It needs at least 36 minutes of measured traffic plus overhead.
Schedule it separately from the capacity runs and leave time for setup,
report transfer and cleanup within the approved lifetime.

```bash
python3 -I -B scripts/http-load-windows.py "$HOME/window-results" --bin-dir "$HOME/bin"
```

After copying each `report.json` with its parent directory name, run
the same script locally with the report root and `--summary-only`.

The [concurrency comparison](http-load.md#how-many-requests-should-run-at-once)
needs **57 minutes 36 seconds of measurement alone**. Setup, warm-up,
drain, retrieval and teardown take additional time. A one-hour instance
window is too short. Use the [Linux runner](http-load.md#run-on-a-clean-linux-runner)
or a host with enough time remaining. Add `--concurrency` on both the
measurement and summary commands and choose a new directory.

## Retain the reports and delete the stack

Collect only `report.json` and `report.html` from each result directory
before shutdown. Systems Manager output can be truncated. Transfer larger
reports in checked chunks and compare SHA-256 values at both ends. Do not
export the temporary identity directory, environment, command logs or raw
stack samples. Keep the test revision and runtime versions with the results.

Delete the stack even on a failed or interrupted test. Verify deletion in
CloudFormation and check the recorded resource IDs independently. The EC2
instance must be terminated, the volume and network interfaces removed, the
public address released, and the test security group, role, managed policy
and instance profile gone. A shutdown timer alone cannot verify cleanup.
