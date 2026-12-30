# Opt-in consumer proposal adapter

[`mesh-consumer-proposal.py`](../scripts/mesh-consumer-proposal.py) adds a
host adapter on top of the local staging workflow in
[`mesh-consumer-update.py`](../scripts/mesh-consumer-update.py). It uses the
same checked release bundle, committed consumer declaration, consumer
verification command, generated rollback notes, deterministic local branch,
and withdrawal marker rules. It does not change consumer pins or configuration
outside the proposal commit.

## Preview and explicit proposal creation

Without `--open-proposal`, the command is a dry run. It re-verifies the bundle
and consumer eligibility, but does not create a local branch, inspect a remote,
call GitHub, or change files. The output identifies the release and the branch
the local staging command would use.

```sh
python3.14 -I -B scripts/mesh-consumer-proposal.py \
  --source-repository /path/to/agentuplink \
  --release-bundle /path/to/checked-candidate-bundle \
  --consumer-repository /path/to/consumer \
  --config .agentuplink-mesh.toml \
  --withdrawal-marker /path/to/local/mesh-withdrawals
```

The write mode is separately opt-in. It requires the GitHub CLI and an explicit
GitHub repository, configured consumer remote, and proposal base branch.
The GitHub CLI handles authentication. Keep credentials in the consumer
environment.

```sh
python3.14 -I -B scripts/mesh-consumer-proposal.py \
  --source-repository /path/to/agentuplink \
  --release-bundle /path/to/checked-candidate-bundle \
  --consumer-repository /path/to/consumer \
  --config .agentuplink-mesh.toml \
  --withdrawal-marker /path/to/local/mesh-withdrawals \
  --remote origin --host-repository OWNER/REPOSITORY --base main \
  --open-proposal
```

With that flag the command first stages or reuses the existing validated local
branch. It checks that the selected Git remote identifies the explicit GitHub
repository, checks that the tested consumer revision matches the remote base,
and compares the remote proposal branch to the exact local commit.
A missing branch is pushed with a normal non-force push. An existing branch is reused only when its commit matches
exactly. The command refuses a conflicting branch or an unpushed local base.

The push names one branch ref, disables tag following and mirror mode, and
does not run the consumer checkout's local pre-push hook. The consumer's
declared verification command has already run during local staging.

The proposal lookup is scoped to the deterministic head branch in the selected
consumer repository. One existing open proposal is reused only if its head belongs
to that same repository, its exact commit matches the validated update, and
its base, title and release identity match. The same checks apply after creation.
The tool leaves closed, modified or duplicate proposals untouched. If the
host creates a proposal but its response is lost,
the next run finds and validates that proposal instead of creating another.
The tool never merges or deploys.

Withdrawal markers are checked by the staging helper and again before pushing
the remote branch. If a marker appears after that push, the adapter checks
again immediately before creating the proposal and refuses the host write. The
remote branch may remain for manual review in that case. It checks the remote
branch again before and after proposal creation to detect concurrent changes.
It never force-pushes or rewrites a remote branch.

The proposal title and body contain release metadata but do not publish the
consumer identifier from `.agentuplink-mesh.toml`. Consumer-specific migration
and rollback details stay in the consumer's staged files.

## Synthetic tests

Run the tests with Python 3.14.

```sh
python3.14 -I -B scripts/test_mesh_consumer_proposal.py -v
```

The tests make disposable source, consumer, and bare Git repositories under a
temporary directory. Git's local `insteadOf` rewrite maps the synthetic
GitHub-shaped remote URL to that temporary bare repository. A fake `gh`
executable stores proposal records in a temporary JSON file. The cases cover
default dry-run behavior, branch and proposal retry after an interrupted host
response, conflicting branches and proposals, stale commits, foreign forks,
unpublished local work, and a withdrawal marker that appears between push and
proposal creation. No hosted service or real
consumer is contacted.
