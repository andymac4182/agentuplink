"""Check the local source pins and Lean proofs. No download or Rust build."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CLIENT = "crates/redis-transport"
LEAN_COMMIT = "ba2cbbf09d4978f416e0ebd1fceeebc2c4138c05"
DRIVER = "72d9d269657d9284e5324d10d572371e41a51b60"
TARGET = "b751b95b17a845139444fea547493ca96b61ebc6"
# Exact client trees. An unrelated commit need not invalidate correspondence.
TREES = {
    "02d1e52f8db330cf477c82ce7b0b8906a88bfcc0": "a83fe18a baseline, historical counterexamples",
    "22a03062784da85b19c055dd160858d2445c654a": "988dcc82 ordered transactions",
    "24113a176e4ac3546479af8957f33df943b49f89": "86ce8c55 assignment and receipt deadlines",
    "c84599241562fb0e8a7e93ca7a9da4b31fddcd50": "95915fec one publication turn",
    TARGET: "72d9d269 separate line and mailbox bounds",
}

PROOFS = {
    "Tickets": "invariant issue frame other same older totalBound clamp sameCapacity",
    "Waiting": ("transfer stopped reserveBound preserve reachable bounded cancellation expired "
                "submitted collected refused noOverbooking"),
    "Backlog": "trimmed delta growth preserve reachable combined",
    "Order": ("assoc eraseOrder preserve reachable order offers wholeCohort untilRelease "
              "closeFollowers beforePending noBypass"),
    "Line": "classified filtered poisoned interrupted evidence ordered endWitness multiPersists",
    "Pool": ("transfer outside cover room commitSucceeds giveBack issuedSound preserveMove "
             "preserve reachable selected atMostOnce returnOnce collection cleanEntry cleanReturn "
             "cleanFactory noReplay lifetime untouched pausedReturn"),
    "Guard": ("lastRef removed preserve reachable noNewPermit readyHead stopAtPending protection "
              "cleanup ownerLast publisherLast retainUntilLast sealedStep sealedForever releaseBudget pays pollBound"),
    "Link": ("publicationTail abandonedTail finishOpen surviving independent localStep finishBox "
             "partition matched append replace waitingSlots returnSlots waitPossible "
             "poolPossible waitBox poolBox acquisitions returns actualSpace shutdown"),
    "Deadline": "eligible expiryResponse first firstLive sweepOrder timer beforeDeadline lateReturn priorFailure",
    "Service": "enabled probeFirst firstLive expiredReply skip minted delivery handoff",
    "Owner": ("mustServe noPhantom oneAtATime finishProbes sweepExpiry oneArrival selected "
              "probed kept fillIdle receiptIdle preserve reachable fillValid projections queued observedHead"),
    "Idle": "insertClean oldest preserve reachable checkout",
    "Schedules": ("parked separateLine threePhysical refusedInFlight zeroWaiting smallerMailbox atDeadline "
                  "cancelAssigned unpolledHead earlierBehind answeredStillCharged reversePolling "
                  "delayedRegistration withdrawHead overlappingFast oldProbe pausedHead pruneMiddle "
                  "publishedDeadline closedBeforeExpiry sweptDeadline consecutiveCompletions "
                  "ownerPasses lateReceipt lostOneshot fullReturn eitherReturnOrder pausedReturn "
                  "notQuiet oldAndOrdered terminalReplies dirtyFollowedByClean "
                  "collectBeforeFinish earlierTailLast twoTailsOneSlot "
                  "lateWithHeld twoLate readyBeforeLate drainLimit ownerAfterPublisher rawAlone racingUpgrade "
                  "insideSend"),
}

# For each mutation check both the first broken theorem and an independently
# reduced concrete result. Partial proofs and unrelated errors cannot pass.
POST = ".enter, .act 0 .reserve, .act 0 (.sample 0 ⟨0, 1⟩), .act 0 .publish, .act 0 .leave"
REPLACE = f"{POST}, .enter, .act 1 .reserve, .act 1 (.sample 0 ⟨1, 1⟩), .act 1 .publish"
LEASE = ".start 1, .connected {}, .offer true"
RETURN = ".act 0 .reserve, .act 0 .send"
LATE = ".reserve, .protect, .close, .poll false, .dropOwner, .beginSend, .publish, .finish"
TWO_DIALS = (".select (.arrival ⟨0, 10⟩ 1), .sweep 1 [], .select (.arrival ⟨1, 20⟩ 2), "
             ".sweep 2 [], .select .connected")
HEAD_AT_10 = "decideHead { line := [⟨7, 10⟩] } { idle := 1 } true false 10"
# Module, expected theorem, old rule, new rule, observation, original, mutant.
CONTROLS = [
    ("Waiting", "preserve", "if raw s < waiting", "if raw s ≤ waiting",
     "(run (step 8 0) {} [.enter]).live", "0", "1"),
    ("Waiting", "transfer", "if room then", "if room || true then",
     f"(run (step 8 1) {{}} [{REPLACE}]).used", "1", "2"),
    ("Waiting", "transfer", "| .posted t, .leave => ⟨.stale t, true, .keep", "| .posted t, .leave => ⟨.stale t, false, .keep",
     f"(run (step 8 1) {{}} [{POST}]).live", "0", "1"),
    ("Waiting", "transfer", "| .posted t, .leave => ⟨.stale t, true, .keep", "| .posted t, .leave => ⟨.stale t, true, .give",
     f"total message (run (step 8 1) {{}} [{REPLACE}]).calls", "1", "2"),
    ("Waiting", "expired", "if now < t.deadline then ⟨.sampled t", "if now ≤ t.deadline then ⟨.sampled t",
     "(move true .reserved (.sample 2 ⟨0, 2⟩)).next", ".done", ".sampled ⟨0, 2⟩"),
    ("Backlog", "trimmed", ".abandoned _ => .done", ".abandoned t => .abandoned t",
     "total onLine (trim [.abandoned ⟨0, 1⟩])", "0", "1"),
    ("Order", "preserve", "i == x.id && s.granted.isEmpty", "i == x.id",
     "(run step {} [.join ⟨0, 10⟩, .join ⟨1, 10⟩, .grant 0, .grant 1, .send 1 0, "
     ".release, .send 0 0]).sent", "[⟨0, 10⟩]", "[⟨1, 10⟩, ⟨0, 10⟩]"),
    ("Order", "preserve", "line := s.line ++ [x]", "line := x :: s.line",
     "(run step {} [.join ⟨0, 10⟩, .grant 0, .send 0 0, .release, .join ⟨1, 10⟩, "
     ".grant 1, .send 1 0, .release, .receive, .receive, .offer]).offered", "[⟨0, 10⟩]", "[⟨1, 10⟩]"),
    ("Order", "untilRelease", "s.granted.isEmpty && !s.releasing", "s.granted.isEmpty",
     "(run step {} [.join ⟨0, 10⟩, .join ⟨1, 10⟩, .grant 0, .send 0 0, .grant 1]).granted",
     "[]", "[⟨1, 10⟩]"),
    ("Line", "evidence", "(.discard, .ok) => .clear", "(.discard, .ok) | (.discard, .error) => .clear",
     "scan .clear [(.multi, .ok), (.discard, .error), (.unwatch, .queued)]", ".multi", ".clear"),
    ("Pool", "preserve", "size s < limit", "size s ≤ limit",
     "(Tickets.run (step 1) {} [.start 1, .start 2]).making", "1", "2"),
    ("Pool", "transfer", "| .reserved, .send =>", "| .reserved, .send | .posted, .send =>",
     f"(claim (Tickets.run (step 1) {{}} [{LEASE}, {RETURN}, .act 0 .send]) 0).posts", "1", "2"),
    ("Pool", "transfer", "posts := t.posts + 1 }, .stay", "posts := t.posts + 1 }, .receive none",
     f"(Tickets.run (step 1) {{}} [{LEASE}, {RETURN}]).inUse", "1", "0"),
    ("Pool", "transfer", "packet := payload t.line", "packet := some t.line",
     f"(Tickets.run (step 1) {{}} [{LEASE}, .act 0 (.run .interrupted), {RETURN}, .act 0 .collect]).idle",
     "0", "1"),
    ("Guard", "lastRef", "s.released + s.queued, queued := 0", "s.released + s.queued, queued := s.queued",
     f"(run (step 2) {{}} [{LATE}]).queued", "0", "1"),
    ("Guard", "lastRef", "if s.strong = 1 then", "if s.strong = 2 then",
     f"(run (step 2) {{}} [{LATE}]).queued", "0", "1"),
    ("Guard", "protection", "if s.strong = 0 then", "if false then",
     "(run (step 1) {} [.reserve, .close, .poll false, .dropOwner, .protect]).armed", "0", "1"),
    ("Guard", "stopAtPending", "else { s with mode := .parked }", "else { s with mode := .closing }",
     "(run (step 1) {} [.reserve, .protect, .close, .poll false]).mode", ".parked", ".closing"),
    ("Link", "publicationTail", "[.beginSend, .publish]", "[.abandon]",
     "(run (Guard.step 1) (inbox 1 0 0 0 0) (events .reserved .posted)).queued", "1", "0"),
    ("Deadline", "eligible", "if w.deadline ≤ now", "if w.deadline < now",
     "waiting ⟨0, 10, false⟩ 10", ".expired .timedOutLeaseNo", ".live"),
    ("Deadline", "beforeDeadline", "if deadline ≤ now", "if deadline < now",
     "(receive 10 10 (.lease 0)).1", ".timedOut", ".success 0"),
    ("Deadline", "lateReturn", "(.timedOut, [.act i .reserve, .act i .send])", "(.timedOut, [])",
     "(receive 10 11 (.lease 0)).2.length", "2", "0"),
    ("Service", "delivery", "(none, [.act i .reserve, .act i .send])", "(none, [])",
     "(deliver (.give ⟨7, 10⟩) 0 none).2.length", "2", "0"),
    ("Service", "probeFirst", "| .discard => Pool.step c p (.offer false)", "| .discard => p",
     "(checkout 1 { idle := 1 } .discard).idle", "0", "1"),
    ("Service", "skip", "| .skip _ _ => Order.step s (.prune 0)", "| .skip _ _ => Order.step s (.prune 1)",
     "(advance { line := [⟨0, 10⟩, ⟨1, 20⟩] } (.skip ⟨0, 10⟩ none)).line", "[⟨1, 20⟩]", "[⟨0, 10⟩]"),
    ("Idle", "insertClean", "| none => xs", "| none => ⟨source, {}⟩ :: xs",
     "(insert [] { tx := .multi } none).length", "0", "1"),
    # Deadline continuity, kind of the attempted error and observed outcome.
    ("Waiting", "submitted", ".publish => ⟨.posted t, false, .keep⟩",
     ".publish => ⟨.posted { t with deadline := t.deadline + 10 }, false, .keep⟩",
     "submit ⟨7, 10⟩ 9", "some ⟨7, 10⟩", "some ⟨7, 20⟩"),
    ("Service", "enabled", "⟨t.id, t.deadline, closed⟩ now", "⟨t.id, t.deadline + 10, closed⟩ now",
     HEAD_AT_10, ".skip ⟨7, 10⟩ (some .timedOutLeaseNo)", ".give ⟨7, 10⟩"),
    ("Service", "delivery", "Deadline.receive t.deadline now", "Deadline.receive (t.deadline + 10) now",
     "(deliver (.give ⟨7, 10⟩) 0 (some 11)).1", "some .timedOut", "some (.success 0)"),
    ("Deadline", "expiryResponse", "then .expired .timedOutLeaseNo", "then .expired .closedLeaseNo",
     "waiting ⟨7, 10, false⟩ 10", ".expired .timedOutLeaseNo", ".expired .closedLeaseNo"),
    ("Service", "expiredReply", ".expired reason => .skip t (some reason)",
     ".expired _ => .skip t (some .closedLeaseNo)", f"(deliver ({HEAD_AT_10}) 0 (some 11)).1",
     "some .timedOut", "some .closed"),
    ("Owner", "sweepExpiry", ".expired reason => (rest.1, (.skip t (some reason), 0) :: rest.2)",
     ".expired _ => (rest.1, rest.2)", "(sweepLine 10 [] [⟨7, 10⟩]).2.length", "1", "0"),
    # No second completion or premature sweep while a probe is owed.
    ("Owner", "mustServe", "if selectable s && ready s e then",
     "if (selectable s || s.serving) && ready s e then",
     f"(run (step 2) {{}} [{TWO_DIALS}, .select .connected]).pool.idle", "1", "2"),
    ("Owner", "finishProbes", "if s.serving && settled s then", "if s.serving || settled s then",
     f"(run (step 2) {{}} [{TWO_DIALS}, .sweep 3 []]).serving", "true", "false"),
    # A collected packet can leave a guard. Finishing must release it.
    ("Link", "publicationTail", "[.beginSend, .publish]", "[.beginSend, .publish, .finish]",
     "(run (Guard.step 1) (inbox 1 0 0 0 0) (events .reserved .posted ++ [.receive])).tail", "1", "0"),
    ("Link", "finishOpen", ":= Guard.step c g .finish", ":= Guard.step c g .receive",
     "(finish 1 (inbox 0 0 1 1 1)).tail", "0", "1"),
    ("Owner", "noPhantom", "if selectable s && ready s e then", "if selectable s then",
     "(step 1 {} (.select .connected)).serving", "false", "true"),
    ("Owner", "selected", "pool := Pool.step c s.pool (.connected {})",
     "pool := Pool.step c (Pool.step c s.pool (.connected {})) (.connected {})",
     f"(run (step 2) {{}} [{TWO_DIALS}]).pool.idle", "1", "2"),
    ("Service", "expiredReply", ".expired reason => .skip t (some reason)",
     ".expired _ => .skip t none", HEAD_AT_10, ".skip ⟨7, 10⟩ (some .timedOutLeaseNo)",
     ".skip ⟨7, 10⟩ none"),
    # Change only the buffered ticket. The caller must still see its original cutoff.
    ("Owner", "queued", "| .give _ | .skip _ (some _) =>",
     "| .give t => s.replies ++ [(.give { t with deadline := t.deadline + 10 }, s.pool.leases.length)]\n"
     "    | .skip _ (some _) =>",
     "(run (step 1) {} [.select (.arrival ⟨7, 10⟩ 9), .sweep 9 [], .select .connected, "
     ".probe true false 9, .sweep 9 [], .observe (some 11)]).observed",
     "[some .timedOut]", "[some (.success 0)]"),
]


def git(*args):
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, text=True, timeout=20,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1"),
    ).strip()


def check_driver(rev=None):
    if rev is not None and not re.fullmatch("[0-9a-f]{40}", rev):
        raise SystemExit("--driver requires a full local commit hash")
    commit = git("rev-parse", "--verify", (rev or "HEAD") + "^{commit}")
    tree = git("rev-parse", "--verify", commit + ":" + CLIENT)
    if tree not in TREES or (rev in (None, DRIVER) and tree != TARGET):
        raise SystemExit(f"Unreviewed Redis client tree {tree} at {commit}")
    lock = git("show", commit + ":Cargo.lock")
    if re.findall(r'^name = "tokio"\nversion = "([^"]+)"$', lock, re.M) != ["1.54.2"]:
        raise SystemExit(f"Recheck Tokio correspondence at {commit}")
    if rev is None and git("status", "--porcelain", "--", CLIENT, "Cargo.lock"):
        raise SystemExit("Local Redis client or lockfile differs from HEAD")
    print(f"Driver {commit}, tree {tree} ({TREES[tree]})", flush=True)
    return tree


def check(lean, work, module, source, names, *, build=False, broken=None):
    path = work / f"{module}.lean"
    reports = [f"Redis.Lease.{module}.{name}" for name in names]
    path.write_text(source + "".join(f"\n#print axioms {n}" for n in reports) + "\n")
    args = [lean, "-j1", "-DwarningAsError=true"]
    if build:
        args.extend(["-o", work / f"{module}.olean"])
    result = subprocess.run([*args, path.name], cwd=work, text=True, timeout=60,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    if broken:
        first = re.search(rf"^{module}\.lean:(\d+):\d+: error: (.*)", result.stdout, re.M)
        proof_error = ("unsolved goals", "type mismatch", "Application type mismatch",
                       "tactic 'rewrite' failed", "tactic 'split' failed", "'change' tactic failed",
                       "tactic 'rfl' failed", "tactic 'introN' failed")
        if first and result.returncode == 1 and first[2].startswith(proof_error):
            lines = source.splitlines()[:int(first[1])]
            commands = [line for line in lines if re.match(r"^\w", line)]
            if commands[-1].startswith(f"theorem {broken} "):
                return
        raise SystemExit(f"Expected first proof failure in {module}.{broken}\n{result.stdout}")
    expected = [f"'{n}' does not depend on any axioms" for n in reports]
    if result.returncode or result.stdout.splitlines() != expected:
        raise SystemExit(f"Invalid proof or axiom report in {module}\n{result.stdout}")


def probe(i, expr, value):
    return f"\ntheorem probe{i} : ({expr}) = {value} := rfl\n"


def audit(lean, work, module, inventory):
    source = (HERE / f"{module}.lean").read_text()
    names = inventory.split()
    if re.findall(r"^theorem (\w+)", source, re.M) != names or re.search(
            r"\b(sorry|admit|axiom|unsafe|opaque|native_decide|lemma)\b|^#", source, re.M):
        raise SystemExit(f"Unexpected declarations in {module}")
    end = f"end Redis.Lease.{module}\n"
    if not source.endswith(end):
        raise SystemExit(f"Missing namespace end in {module}")
    body = source[:-len(end)]
    for i, (name, _, _, _, obs, good, _) in enumerate(CONTROLS):
        if name == module:
            body += probe(i, obs, good)
            names.append(f"probe{i}")
    check(lean, work, module, body + end, names, build=True)
    print(f"{module}: {len(inventory.split())} checked", flush=True)


def mutation(lean, work, i, control):
    module, theorem, old, new, obs, _, bad = control
    source = (HERE / f"{module}.lean").read_text()
    if source.count(old) != 1:
        raise SystemExit(f"Missing or ambiguous mutation in {module}: {old}")
    mutant = source.replace(old, new)
    # First compile just the changed definitions and a proof of the bad value.
    prefix = mutant.split("\ntheorem ", 1)[0]
    if new not in prefix:
        raise SystemExit(f"Mutation outside the model in {module}")
    witness = prefix + probe(i, obs, bad) + f"end Redis.Lease.{module}\n"
    check(lean, work, module, witness, [f"probe{i}"])
    check(lean, work, module, mutant, [], broken=theorem)
    print(f"Control {i+1}: {module}.{theorem} rejected {new!r}, observed {bad}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lean", type=Path, help="Path to the isolated Lean 4.22.0 binary")
    parser.add_argument("--driver", action="append", default=[], help="Additional local driver commit")
    parser.add_argument("--negative", action="store_true", help="Require all negative controls")
    args = parser.parse_args()
    for rev in dict.fromkeys([None, DRIVER, *args.driver]):
        check_driver(rev)
    if {p.stem for p in HERE.glob("*.lean")} != set(PROOFS):
        raise SystemExit("Lean module inventory changed")
    lean = args.lean.resolve(strict=True)
    for key in list(os.environ):
        if key.startswith("LEAN_"):
            del os.environ[key]
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".verify-") as tmp:
        work = Path(tmp)
        os.environ.update(LEAN_PATH=tmp, HOME=tmp, TMPDIR=tmp)
        version = subprocess.check_output([lean, "--version"], text=True, timeout=15).strip()
        if not version.startswith("Lean (version 4.22.0,") or f"commit {LEAN_COMMIT}," not in version:
            raise SystemExit(f"Unexpected Lean distribution: {version}")
        print(version, flush=True)
        for module, inventory in PROOFS.items():
            audit(lean, work, module, inventory)
        if args.negative:
            altered = work / "mutations"
            altered.mkdir()
            for i, control in enumerate(CONTROLS):
                mutation(lean, altered, i, control)
    count = sum(len(s.split()) for s in PROOFS.values())
    print(f"Passed {count} axiom-free theorems and {len(CONTROLS)} original observations. "
          f"Mutations verified: {len(CONTROLS) if args.negative else 0}")


if __name__ == "__main__":
    main()
