#!/usr/bin/env python3
"""Open one opt-in proposal for a locally staged shared-mesh consumer update.

Without --open-proposal this command is a local dry run. The explicit write
mode reuses mesh-consumer-update.py, pushes only its exact validated commit,
and reconciles one GitHub pull request. It never merges or deploys.
"""

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent.parent
HOST_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
FULL_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
FULL_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
PR_FIELDS = "number,url,title,body,headRefName,headRefOid,isCrossRepository,baseRefName,state"


class ConsumerProposalError(ValueError):
    """A local stage, remote branch, or hosted proposal is inconsistent."""


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load mesh consumer helper {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UPDATER = load_script("mesh_consumer_update", ROOT / "scripts" / "mesh-consumer-update.py")


def git(repository, *arguments, check=True):
    result = subprocess.run(
        ["git", "-C", str(repository), *map(str, arguments)],
        capture_output=True,
        check=False,
    )
    if check and result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ConsumerProposalError(f"git {arguments[0]} failed: {detail or result.returncode}")
    return result


def git_text(repository, *arguments):
    return git(repository, *arguments).stdout.decode("utf-8", errors="replace").strip()


def validate_branch(repository, branch, label):
    result = git(repository, "check-ref-format", "--branch", branch, check=False)
    if result.returncode:
        raise ConsumerProposalError(f"{label} is not a valid Git branch name")


def remote_oid(repository, remote, ref):
    result = git(repository, "ls-remote", "--heads", remote, ref, check=False)
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ConsumerProposalError(f"could not read remote branch {ref}: {detail or result.returncode}")
    entries = [line.split() for line in result.stdout.decode("ascii", errors="strict").splitlines() if line]
    if not entries:
        return None
    if len(entries) != 1 or len(entries[0]) != 2 or entries[0][1] != ref or not FULL_COMMIT.fullmatch(entries[0][0]):
        raise ConsumerProposalError(f"remote returned an ambiguous or invalid value for {ref}")
    return entries[0][0]


def github_repository_from_url(value):
    ssh_scp = re.fullmatch(r"(?:git@)?github\.com:([^/]+)/([^/]+?)(?:\.git)?", value)
    if ssh_scp:
        owner, name = ssh_scp.groups()
    else:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("https", "ssh")
            or parsed.hostname != "github.com"
            or parsed.query
            or parsed.fragment
        ):
            raise ConsumerProposalError("selected remote must point to the requested GitHub repository")
        if parsed.username and not (parsed.scheme == "ssh" and parsed.username == "git" and not parsed.password):
            raise ConsumerProposalError("selected remote must point to the requested GitHub repository")
        parts = parsed.path.strip("/").split("/")
        if len(parts) != 2:
            raise ConsumerProposalError("selected remote must point to the requested GitHub repository")
        owner, name = parts
        if name.endswith(".git"):
            name = name[:-4]
    return f"{owner}/{name}"


def validate_remote_target(repository, remote, host_repository):
    configured = git(repository, "config", "--get-all", f"remote.{remote}.url", check=False)
    fetch_urls = [line for line in configured.stdout.decode("utf-8", errors="replace").splitlines() if line]
    push_result = git(repository, "config", "--get-all", f"remote.{remote}.pushurl", check=False)
    push_urls = [line for line in push_result.stdout.decode("utf-8", errors="replace").splitlines() if line]
    if len(fetch_urls) != 1 or len(push_urls) > 1:
        raise ConsumerProposalError(f"remote {remote!r} must have one fetch URL and at most one push URL")
    for value in fetch_urls + push_urls:
        if github_repository_from_url(value).casefold() != host_repository.casefold():
            raise ConsumerProposalError("selected Git remote and --host-repository identify different repositories")


def host_marker(update):
    return "\n".join((
        "<!-- agentuplink-mesh-proposal-v1",
        f"release: {update['release']}",
        f"source-commit: {update['source_commit']}",
        f"manifest-sha256: {update['manifest_sha256']}",
        "-->",
    ))


def proposal_title(update):
    return f"chore(deps): stage Agent Uplink mesh {update['release']}"


def proposal_body(update):
    return "\n".join((
        f"This proposal stages qualified shared-mesh release `{update['release']}`.",
        "Review the staged migration and rollback notes, then run the consumer's normal checks before adoption.",
        "This command does not merge or deploy the proposal.",
        "",
        host_marker(update),
        "",
    ))


def gh(arguments, cwd):
    executable = shutil.which("gh")
    if executable is None:
        raise ConsumerProposalError("GitHub CLI `gh` is required for --open-proposal")
    result = subprocess.run(
        [executable, *arguments],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        raise ConsumerProposalError(f"GitHub CLI {arguments[0]} failed: {detail}")
    return result.stdout


def list_proposals(host_repository, branch, repository):
    output = gh(
        [
            "pr", "list", "--repo", host_repository, "--state", "all", "--head", branch,
            "--json", PR_FIELDS,
        ],
        repository,
    )
    try:
        proposals = json.loads(output)
    except json.JSONDecodeError as error:
        raise ConsumerProposalError(f"GitHub CLI returned invalid proposal JSON: {error}") from error
    if not isinstance(proposals, list) or any(not isinstance(item, dict) for item in proposals):
        raise ConsumerProposalError("GitHub CLI proposal result must be a JSON array")
    return proposals


def validate_proposal(proposal, update, branch, base):
    if proposal.get("headRefName") != branch:
        raise ConsumerProposalError("existing proposal has a different head branch")
    if proposal.get("isCrossRepository") is not False:
        raise ConsumerProposalError("proposal head must be in the selected consumer repository")
    if proposal.get("headRefOid") != update["commit"]:
        raise ConsumerProposalError("proposal head does not match the verified consumer commit")
    if proposal.get("baseRefName") != base:
        raise ConsumerProposalError("existing proposal targets a different base branch")
    if proposal.get("title") != proposal_title(update) or proposal.get("body") != proposal_body(update):
        raise ConsumerProposalError("existing proposal has conflicting release contents")
    if str(proposal.get("state", "")).upper() != "OPEN":
        raise ConsumerProposalError("a proposal for this release already exists but is not open")
    if not isinstance(proposal.get("number"), int) or not isinstance(proposal.get("url"), str):
        raise ConsumerProposalError("existing proposal is missing its number or URL")


def matching_proposal(host_repository, branch, repository, update, base):
    proposals = list_proposals(host_repository, branch, repository)
    if len(proposals) > 1:
        raise ConsumerProposalError("multiple proposals already use the staged head branch")
    if not proposals:
        return None
    proposal = proposals[0]
    validate_proposal(proposal, update, branch, base)
    return proposal


def updater_arguments(args, stage):
    return argparse.Namespace(
        source_repository=args.source_repository,
        release_bundle=args.release_bundle,
        consumer_repository=args.consumer_repository,
        config=args.config,
        base=args.consumer_base,
        withdrawal_marker=args.withdrawal_marker,
        stage=stage,
    )


def validate_update_identity(update):
    if (
        not isinstance(update.get("release"), str)
        or not isinstance(update.get("source_commit"), str)
        or not FULL_COMMIT.fullmatch(update["source_commit"])
        or not isinstance(update.get("manifest_sha256"), str)
        or not FULL_DIGEST.fullmatch(update["manifest_sha256"])
    ):
        raise ConsumerProposalError("local staging returned an invalid release identity")


def recheck_withdrawal(args, update):
    UPDATER.refuse_withdrawn(
        args.withdrawal_marker,
        update["release"],
        update["source_commit"],
        update["manifest_sha256"],
    )


def push_exact_branch(repository, remote, branch, commit, before_write):
    ref = f"refs/heads/{branch}"
    current = remote_oid(repository, remote, ref)
    if current == commit:
        return False
    if current is not None:
        raise ConsumerProposalError(
            f"remote proposal branch {branch} has conflicting commit {current}; expected {commit}"
        )
    before_write()
    pushed = git(
        repository,
        "-c", "core.hooksPath=" + os.devnull,
        "-c", f"remote.{remote}.mirror=false",
        "-c", "push.followTags=false",
        "push", remote, f"{commit}:{ref}", check=False,
    )
    confirmed = remote_oid(repository, remote, ref)
    if confirmed != commit:
        detail = pushed.stderr.decode(errors="replace").strip()
        if confirmed is not None:
            raise ConsumerProposalError(
                f"remote proposal branch {branch} changed during push to {confirmed}; expected {commit}"
            )
        raise ConsumerProposalError(f"could not push proposal branch {branch}: {detail or pushed.returncode}")
    return pushed.returncode == 0


def open_proposal(args, update):
    repository = args.consumer_repository.resolve()
    branch = update.get("branch")
    commit = update.get("commit")
    if not isinstance(branch, str) or not isinstance(commit, str) or not FULL_COMMIT.fullmatch(commit):
        raise ConsumerProposalError("local staging did not return a proposal branch and commit")
    validate_branch(repository, branch, "staged proposal branch")
    validate_branch(repository, args.base, "proposal base branch")
    if not HOST_REPOSITORY.fullmatch(args.host_repository):
        raise ConsumerProposalError("--host-repository must be an explicit OWNER/REPOSITORY value")
    configured_remotes = set(git_text(repository, "remote").splitlines())
    if args.remote not in configured_remotes:
        raise ConsumerProposalError(f"consumer repository has no configured remote named {args.remote!r}")
    validate_remote_target(repository, args.remote, args.host_repository)

    base_ref = f"refs/heads/{args.base}"
    remote_base = remote_oid(repository, args.remote, base_ref)
    if remote_base is None:
        raise ConsumerProposalError(f"remote base branch {args.base} does not exist")

    if git_text(repository, "rev-parse", f"{commit}^") != remote_base:
        raise ConsumerProposalError("remote base differs from the tested consumer revision")

    recheck_withdrawal(args, update)
    pushed = push_exact_branch(
        repository,
        args.remote,
        branch,
        commit,
        lambda: recheck_withdrawal(args, update),
    )

    ref = f"refs/heads/{branch}"
    if remote_oid(repository, args.remote, ref) != commit:
        raise ConsumerProposalError(
            f"remote proposal branch {branch} changed before proposal lookup; expected {commit}"
        )
    existing = matching_proposal(args.host_repository, branch, repository, update, args.base)
    if existing is not None:
        return {
            "status": "reused",
            "local_status": update["status"],
            "branch": branch,
            "commit": commit,
            "proposal_number": existing["number"],
            "proposal_url": existing["url"],
            "remote_branch": "reused" if not pushed else "pushed",
            "host_proposal": "reused",
        }

    if remote_oid(repository, args.remote, ref) != commit:
        raise ConsumerProposalError(
            f"remote proposal branch {branch} changed at the proposal write boundary; expected {commit}"
        )
    if remote_oid(repository, args.remote, base_ref) != remote_base:
        raise ConsumerProposalError("remote base changed before proposal creation")
    recheck_withdrawal(args, update)
    body = proposal_body(update)
    create = subprocess.run(
        [
            shutil.which("gh") or "gh", "pr", "create", "--repo", args.host_repository,
            "--head", branch, "--base", args.base, "--title", proposal_title(update), "--body", body,
        ],
        cwd=repository,
        capture_output=True,
        text=True,
        check=False,
    )
    created = create.returncode == 0
    try:
        existing = matching_proposal(args.host_repository, branch, repository, update, args.base)
    except ConsumerProposalError:
        if not created:
            detail = create.stderr.strip() or create.stdout.strip() or f"exit code {create.returncode}"
            raise ConsumerProposalError(f"GitHub proposal creation failed: {detail}") from None
        raise
    if existing is None:
        detail = create.stderr.strip() or create.stdout.strip() or f"exit code {create.returncode}"
        raise ConsumerProposalError(f"GitHub proposal was not visible after create: {detail}")
    if remote_oid(repository, args.remote, ref) != commit:
        raise ConsumerProposalError(
            f"proposal exists, but remote branch {branch} changed during proposal creation; inspect it manually"
        )
    return {
        "status": "opened" if created else "retry",
        "local_status": update["status"],
        "branch": branch,
        "commit": commit,
        "proposal_number": existing["number"],
        "proposal_url": existing["url"],
        "remote_branch": "reused" if not pushed else "pushed",
        "host_proposal": "created" if created else "reconciled-after-interruption",
    }


def run(args):
    with UPDATER.clean_git_context():
        update = UPDATER.stage(updater_arguments(args, args.open_proposal))
        validate_update_identity(update)
        if update["status"] == "current":
            return {"status": "current", "local": update, "host_proposal": "not-needed"}
        if not args.open_proposal:
            return {
                "status": "preview",
                "local_status": update["status"],
                "consumer": update.get("consumer"),
                "release": update["release"],
                "source_commit": update["source_commit"],
                "manifest_sha256": update["manifest_sha256"],
                "branch": update.get("branch"),
                "commit": update.get("commit"),
                "host_proposal": "not-checked; pass --open-proposal to reconcile and write",
            }
        return open_proposal(args, update)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-repository", type=Path, required=True,
                        help="local Agent Uplink checkout used to re-verify the release")
    parser.add_argument("--release-bundle", type=Path, required=True,
                        help="checked candidate bundle")
    parser.add_argument("--consumer-repository", type=Path, required=True,
                        help="opted-in consumer checkout")
    parser.add_argument("--config", default=".agentuplink-mesh.toml",
                        help="committed consumer declaration path")
    parser.add_argument("--consumer-base", default="HEAD",
                        help="committed consumer revision to update (default: HEAD)")
    parser.add_argument("--withdrawal-marker", type=Path, action="append", required=True,
                        help="local withdrawal marker file or directory; may be repeated")
    parser.add_argument("--remote", default="origin",
                        help="configured consumer Git remote (default: origin)")
    parser.add_argument("--host-repository",
                        help="explicit GitHub OWNER/REPOSITORY target, required for write mode")
    parser.add_argument("--base", default="main",
                        help="GitHub pull request base branch (default: main)")
    parser.add_argument("--open-proposal", action="store_true",
                        help="stage, push the exact proposal branch, and create or reuse one open GitHub proposal")
    args = parser.parse_args(argv)
    if args.open_proposal and not args.host_repository:
        parser.error("--host-repository is required with --open-proposal")
    try:
        result = run(args)
    except (
        ConsumerProposalError,
        UPDATER.ConsumerUpdateError,
        UPDATER.RECOVERY.RecoveryPlanError,
        OSError,
        TypeError,
        ValueError,
        subprocess.CalledProcessError,
    ) as error:
        raise SystemExit(f"Mesh consumer proposal: {error}") from error
    print(json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
