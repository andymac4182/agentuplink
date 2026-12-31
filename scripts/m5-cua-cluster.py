#!/usr/bin/env python3
"""Fail-closed validation for live M5 CUA cluster proofs.

The Rust fixture writes these payload-free proofs from Redis owner reads and
production relay snapshots. This file deliberately has no network or desktop
dependencies so its rejection paths can run offline.
"""

import argparse
import json
import re
import sys
import time
from pathlib import Path


RUN_ID = re.compile(r"[0-9a-f]{12}\Z")
MAX_PROOF_AGE_MS = 180_000
MAX_CLOCK_SKEW_MS = 5_000
LEASE_IDLE_EXPIRY_MS = 300_000
MAX_LEASE_REVOCATION_MS = 30_000
MAX_PRINCIPAL_END_SIGNAL_MS = 5_000


class ProofError(ValueError):
    pass


def _read_fresh(path, *, run_id, run_started_ms, schema, now_ms=None):
    path = Path(path)
    try:
        proof = json.loads(path.read_text())
        stat = path.stat()
    except (OSError, json.JSONDecodeError) as error:
        raise ProofError(f"cannot read current proof {path}: {error}") from error
    if not isinstance(proof, dict) or proof.get("schema") != schema:
        raise ProofError("proof schema is absent or unsupported")
    if not isinstance(run_id, str) or RUN_ID.fullmatch(run_id) is None:
        raise ProofError("expected run id is malformed")
    if proof.get("run_id") != run_id:
        raise ProofError("proof belongs to another fixture run")
    if type(run_started_ms) is not int or run_started_ms <= 0:
        raise ProofError("fixture start timestamp is malformed")
    observed = proof.get("observed_at_ms")
    if type(observed) is not int or observed < run_started_ms:
        raise ProofError("proof timestamp is absent or predates this fixture")
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if observed > now_ms + MAX_CLOCK_SKEW_MS:
        raise ProofError("proof timestamp is in the future")
    if now_ms - observed > MAX_PROOF_AGE_MS:
        raise ProofError("proof is stale")
    mtime_ms = int(stat.st_mtime * 1000)
    if mtime_ms < run_started_ms or now_ms - mtime_ms > MAX_PROOF_AGE_MS:
        raise ProofError("proof file is stale or predates this fixture")
    return proof


def _identity_and_rotation(proof):
    if proof.get("owner_node") != "relay-a":
        raise ProofError("authoritative owner is not the dedicated relay-a")
    if proof.get("ingress_node") != "relay-b" or proof.get("ingress_node") == proof.get("owner_node"):
        raise ProofError("request did not enter through a distinct relay-b ingress")
    if not isinstance(proof.get("owner_session_id"), str) or not proof["owner_session_id"]:
        raise ProofError("owner session identity is absent")
    if type(proof.get("owner_epoch")) is not int or proof["owner_epoch"] < 1:
        raise ProofError("authoritative owner epoch is absent")
    if type(proof.get("rotations_completed")) is not int or proof["rotations_completed"] < 1:
        raise ProofError("owner has no committed rotation")
    before = proof.get("generation_before_rotation")
    after = proof.get("generation_after_rotation")
    if type(before) is not int or type(after) is not int or before < 1 or after <= before:
        raise ProofError("rotation generations do not prove a committed replacement")
    ids = proof.get("matched_request_ids")
    if not _nonempty_ids(ids):
        raise ProofError("there is no correlated ingress and owner request evidence")


def _nonempty_ids(value):
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item for item in value)
        and len(set(value)) == len(value)
    )


def validate_rotation(path, *, run_id, run_started_ms, now_ms=None):
    proof = _read_fresh(
        path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-rotation.v1",
        now_ms=now_ms,
    )
    _identity_and_rotation(proof)
    return {
        "ok": True,
        "owner_node": proof["owner_node"],
        "ingress_node": proof["ingress_node"],
        "rotations_completed": proof["rotations_completed"],
        "generation_before": proof["generation_before_rotation"],
        "generation_after": proof["generation_after_rotation"],
        "correlated_requests": len(proof["matched_request_ids"]),
    }


def validate_final(path, rotation_path, *, run_id, run_started_ms, now_ms=None, lost_answer=False):
    rotation = _read_fresh(
        rotation_path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-rotation.v1",
        now_ms=now_ms,
    )
    _identity_and_rotation(rotation)
    proof = _read_fresh(
        path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-proof.v1",
        now_ms=now_ms,
    )
    _identity_and_rotation(proof)
    if (proof["owner_session_id"], proof["owner_epoch"]) != (
        rotation["owner_session_id"], rotation["owner_epoch"]
    ):
        raise ProofError("final owner differs from the owner that rotated")
    if (proof["generation_before_rotation"], proof["generation_after_rotation"]) != (
        rotation["generation_before_rotation"], rotation["generation_after_rotation"]
    ):
        raise ProofError("final proof does not retain the committed rotation generation")
    if proof["rotations_completed"] < rotation["rotations_completed"]:
        raise ProofError("final proof lost a previously committed rotation")
    if type(proof.get("active_generation")) is not int or proof["active_generation"] < rotation[
        "generation_after_rotation"
    ]:
        raise ProofError("final owner snapshot is behind the committed rotation")
    if proof.get("candidate_generation") is not None:
        raise ProofError("final owner snapshot still has a rotation candidate")
    if not _nonempty_ids(proof.get("pre_rotation_request_ids")):
        raise ProofError("final proof has no pre-rotation ingress evidence")
    if not _nonempty_ids(proof.get("post_rotation_request_ids")):
        raise ProofError("fixture was not repeated through the ingress after rotation")
    matched = proof.get("matched_request_ids")
    post = proof["post_rotation_request_ids"]
    before = proof["pre_rotation_request_ids"]
    if (
        not _nonempty_ids(matched)
        or not set(before).issubset(matched)
        or not set(post).issubset(matched)
        or set(before).intersection(post)
    ):
        raise ProofError("post-rotation requests lack matching ingress and owner evidence")
    click_id = proof.get("lost_answer_request_id")
    if lost_answer:
        if (not isinstance(click_id, str) or not click_id
                or post.count(click_id) != 1 or matched.count(click_id) != 1
                or click_id in before or click_id in rotation["matched_request_ids"]):
            raise ProofError("lost answer lacks one new correlated post-rotation request")
    elif click_id is not None:
        raise ProofError("unexpected lost-answer request in ordinary cluster proof")
    result = {
        "ok": True,
        "owner_node": proof["owner_node"],
        "ingress_node": proof["ingress_node"],
        "rotations_completed": proof["rotations_completed"],
        "active_generation": proof["active_generation"],
        "pre_rotation_requests": len(proof["pre_rotation_request_ids"]),
        "post_rotation_requests": len(post),
    }
    if lost_answer:
        result["lost_answer_request_id"] = click_id
    return result


def _valid_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_revocation(signal_path, consumer_path, backend_before_path, backend_after_path,
                        *, run_id, run_started_ms, now_ms=None):
    signal = _read_fresh(
        signal_path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-lease-revocation-signal.v1",
        now_ms=now_ms,
    )
    consumer = _read_fresh(
        consumer_path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-lease-revocation-consumer.v1",
        now_ms=now_ms,
    )
    backend_before = _read_fresh(
        backend_before_path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-backend-witness.v1",
        now_ms=now_ms,
    )
    backend_after = _read_fresh(
        backend_after_path,
        run_id=run_id,
        run_started_ms=run_started_ms,
        schema="agentuplink.m5-cua-cluster-backend-witness.v1",
        now_ms=now_ms,
    )

    if signal.get("catalog_operation") != "tenant_scoped_revoke_grant":
        raise ProofError("grant withdrawal did not use the tenant-scoped catalog revocation")
    for field in ("tenant_id", "principal_id", "device_id", "service_id"):
        if not isinstance(signal.get(field), str) or not signal[field]:
            raise ProofError(f"revoked grant {field} is absent")
    revision_before = signal.get("grant_revision_before")
    revision_after = signal.get("grant_revision")
    if (type(revision_before) is not int or revision_before < 1
            or type(revision_after) is not int or revision_after != revision_before + 1):
        raise ProofError("tenant-scoped grant revision did not advance exactly once")
    if signal.get("control_message") != "PRINCIPAL_SESSIONS_END":
        raise ProofError("owner did not send the principal-session end control")
    if signal.get("control_reason") != "AUTHORIZATION_REVOKED":
        raise ProofError("principal-session end did not carry the authorization-revoked reason")
    if signal.get("control_owner_node") != "relay-a":
        raise ProofError("principal-session end was not sent by the original owner relay")
    owner_session = signal.get("owner_session_id")
    owner_epoch = signal.get("owner_epoch")
    generation_before = signal.get("active_generation_before")
    generation_after = signal.get("active_generation_after")
    if (not isinstance(owner_session, str) or not owner_session
            or signal.get("owner_session_id_before") != owner_session
            or signal.get("owner_session_id_after") != owner_session):
        raise ProofError("device owner session identity is absent during revocation")
    if (type(owner_epoch) is not int or owner_epoch < 1
            or signal.get("owner_epoch_before") != owner_epoch
            or signal.get("owner_epoch_after") != owner_epoch):
        raise ProofError("device owner epoch is absent during revocation")
    if (type(generation_before) is not int or generation_before < 1
            or type(generation_after) is not int or generation_after < generation_before):
        raise ProofError("device data generation moved backwards during lease revocation")

    sent_before = signal.get("control_sent_before")
    sent_after = signal.get("control_sent_after")
    sent_delta = signal.get("control_sent_delta")
    if (type(sent_before) is not int or type(sent_after) is not int or type(sent_delta) is not int
            or sent_after - sent_before != 1 or sent_delta != 1):
        raise ProofError("the exact revocation did not add one principal-end control send")
    if (type(signal.get("control_failed_delta")) is not int or signal["control_failed_delta"] != 0
            or type(signal.get("control_unsupported_delta")) is not int
            or signal["control_unsupported_delta"] != 0):
        raise ProofError("principal-end control failed or was unsupported")
    signal_elapsed = signal.get("elapsed_ms")
    if type(signal_elapsed) is not int or not 0 <= signal_elapsed <= MAX_PRINCIPAL_END_SIGNAL_MS:
        raise ProofError("principal-end control missed its five-second bound")

    required_true = (
        "holder_acquired", "competitor_refused_before_revoke", "former_holder_refused_by_relay",
        "competitor_acquired_after_revoke", "competitor_released", "same_target", "distinct_lease",
    )
    if any(consumer.get(field) is not True for field in required_true):
        raise ProofError("consumer proof is missing a required lease or refusal outcome")
    if consumer.get("holder_release_attempted") is not False:
        raise ProofError("revoked holder attempted to release the lease")
    status = consumer.get("holder_refusal_status")
    code = consumer.get("holder_refusal_code")
    if not ((status == "403" and code == "FORBIDDEN")
            or (status == "404" and code in ("DEVICE_NOT_FOUND", "SERVICE_NOT_FOUND"))):
        raise ProofError("former holder did not receive the relay's typed authorization refusal")
    if consumer.get("holder_refusal_execution") != "not_dispatched":
        raise ProofError("former holder refusal does not prove zero dispatch")

    for field in ("holder_lease_sha256", "target_sha256"):
        if not _valid_sha256(signal.get(field)) or consumer.get(field) != signal[field]:
            raise ProofError(f"relay and consumer proofs disagree on the held {field}")
    replacement_lease = consumer.get("replacement_lease_sha256")
    replacement_target = consumer.get("replacement_target_sha256")
    if (not _valid_sha256(replacement_lease) or replacement_lease == consumer["holder_lease_sha256"]
            or replacement_target != consumer["target_sha256"]):
        raise ProofError("replacement lease is not a distinct lease on the original target")
    if consumer.get("desktop_action_count") != 0:
        raise ProofError("the revocation subcase performed a desktop or input action")
    operation_order = consumer.get("operation_order")
    if operation_order != [
        "holder.acquire_input_lease",
        "competitor.acquire_input_lease",
        "holder.acquire_input_lease",
        "competitor.acquire_input_lease",
        "competitor.release_input_lease",
    ]:
        raise ProofError("the revocation subcase did not follow the lease-only request order")
    elapsed = consumer.get("elapsed_ms")
    if (type(elapsed) is not int or elapsed < 0 or elapsed >= LEASE_IDLE_EXPIRY_MS
            or elapsed > MAX_LEASE_REVOCATION_MS
            or consumer.get("lease_idle_expiry_ms") != LEASE_IDLE_EXPIRY_MS
            or consumer.get("max_elapsed_ms") != MAX_LEASE_REVOCATION_MS):
        raise ProofError("lease transfer was not measured inside the bounded five-minute idle window")

    for witness in (backend_before, backend_after):
        if (not _valid_sha256(witness.get("endpoint_sha256"))
                or type(witness.get("pid")) is not int or witness["pid"] <= 0
                or type(witness.get("start_ticks")) is not int or witness["start_ticks"] < 0):
            raise ProofError("guest backend process witness is incomplete")
    if (backend_before["endpoint_sha256"], backend_before["pid"], backend_before["start_ticks"]) != (
        backend_after["endpoint_sha256"], backend_after["pid"], backend_after["start_ticks"]
    ):
        raise ProofError("CUA backend endpoint or serving process changed during revocation")

    return {
        "ok": True,
        "owner_node": signal["control_owner_node"],
        "owner_session_id": owner_session,
        "owner_epoch": owner_epoch,
        "grant_revision": signal["grant_revision"],
        "control_message": signal["control_message"],
        "control_sent_delta": sent_delta,
        "control_elapsed_ms": signal_elapsed,
        "holder_refusal_status": status,
        "replacement_lease_released": True,
        "same_target": True,
        "backend_unchanged": True,
        "elapsed_ms": elapsed,
        "lease_idle_expiry_ms": LEASE_IDLE_EXPIRY_MS,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("validate-rotation", "validate-final"):
        command = subparsers.add_parser(name)
        command.add_argument("proof", type=Path)
        command.add_argument("--run-id", required=True)
        command.add_argument("--run-start-ms", required=True, type=int)
        if name == "validate-final":
            command.add_argument("--rotation-proof", type=Path, required=True)
            command.add_argument("--lost-answer", action="store_true")
    revocation = subparsers.add_parser("validate-revocation")
    revocation.add_argument("signal", type=Path)
    revocation.add_argument("consumer", type=Path)
    revocation.add_argument("backend_before", type=Path)
    revocation.add_argument("backend_after", type=Path)
    revocation.add_argument("--run-id", required=True)
    revocation.add_argument("--run-start-ms", required=True, type=int)
    args = parser.parse_args(argv)
    try:
        if args.command == "validate-rotation":
            result = validate_rotation(
                args.proof, run_id=args.run_id, run_started_ms=args.run_start_ms
            )
        elif args.command == "validate-final":
            result = validate_final(
                args.proof,
                args.rotation_proof,
                run_id=args.run_id,
                run_started_ms=args.run_start_ms,
                lost_answer=args.lost_answer,
            )
        else:
            result = validate_revocation(
                args.signal,
                args.consumer,
                args.backend_before,
                args.backend_after,
                run_id=args.run_id,
                run_started_ms=args.run_start_ms,
            )
    except ProofError as error:
        print(f"m5-cua-cluster: proof rejected: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
