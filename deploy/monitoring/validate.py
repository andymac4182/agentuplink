#!/usr/bin/env python3
"""Offline contract checks for the self-hosted relay monitoring bundle.

The relay's metrics vocabulary is deliberately closed.  This check keeps the
Prometheus rules tied to the metric families and label keys actually rendered
by ``crates/tunnel-relay-engine/src/metrics.rs`` and the product families
``crates/tunnel-relay/src/extension.rs`` adds to it.  It does not contact Prometheus, a
relay, Redis, CloudFront, or any other service.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
MONITORING = ROOT / "deploy" / "monitoring"
METRICS_SOURCES = (
    ROOT / "crates" / "tunnel-relay-engine" / "src" / "metrics.rs",
    ROOT / "crates" / "tunnel-relay" / "src" / "extension.rs",
)
PROMETHEUS = MONITORING / "prometheus.yml"
TARGETS = MONITORING / "agent-uplink-relays.example.yml"
ALERTS = MONITORING / "alerts.yml"

METRIC_RE = re.compile(r"\btunnel_relay_[A-Za-z0-9_]+\b")
ALERT_RE = re.compile(r"^\s*-\s+alert:\s*([A-Za-z][A-Za-z0-9_]*)\s*$", re.MULTILINE)
SELECTOR_RE = re.compile(r"\b(tunnel_relay_[A-Za-z0-9_]+)\{([^{}]*)\}")
LABEL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:!?=~?)\s*")

# These are the fixed labels rendered by those sources.  ``job`` and ``instance``
# are Prometheus target labels added by the scrape, not relay metric labels.
METRIC_LABELS: dict[str, frozenset[str]] = {
    "tunnel_relay_build_info": frozenset({"version", "commit"}),
    "tunnel_relay_certificate_not_after_seconds": frozenset({"certificate"}),
    "tunnel_relay_membership_readiness": frozenset({"state"}),
    "tunnel_relay_authority_check_failures_total": frozenset({"class"}),
    "tunnel_relay_listener_under_pressure": frozenset({"listener"}),
    "tunnel_relay_listener_pressure_episodes_total": frozenset({"listener"}),
    "tunnel_relay_listener_capacity_refusals_total": frozenset({"listener"}),
    "tunnel_relay_listener_fairness_handoffs_total": frozenset({"listener"}),
    "tunnel_relay_listener_fairness_recycled_total": frozenset({"listener"}),
    "tunnel_relay_listener_made_room_total": frozenset({"listener"}),
    "tunnel_relay_listener_untaken_answers_total": frozenset({"listener"}),
    "tunnel_relay_sessions_by_rotation_phase": frozenset({"phase"}),
    "tunnel_relay_consumer_refusals_total": frozenset({"route", "stage"}),
    "tunnel_relay_tls_handshakes_refused_total": frozenset({"listener", "reason"}),
    "tunnel_relay_http_proxy_local_stage_microseconds_total": frozenset({"stage"}),
    "tunnel_relay_rotation_freeze_hold_released_total": frozenset({"outcome"}),
    "tunnel_relay_rotation_freeze_hold_refused_total": frozenset({"reason"}),
    "tunnel_relay_peer_faults_total": frozenset({"stage"}),
    "tunnel_relay_peer_fault_causes_total": frozenset({"cause"}),
}

REQUIRED_ALERTS = frozenset(
    {
        "AgentUplinkRelayTargetMissing",
        "AgentUplinkRelayScrapeDown",
        "AgentUplinkRelayNotReady",
        "AgentUplinkMembershipNotReady",
        "AgentUplinkAuthorityNotReady",
        "AgentUplinkNodeFenced",
        "AgentUplinkPeerRouteUnavailable",
        "AgentUplinkDeviceSocketPairDegraded",
        "AgentUplinkExitPoolBelowTwo",
        "AgentUplinkOwnerWriteUnknown",
        "AgentUplinkLeaseRenewalLate",
        "AgentUplinkListenerPressure",
        "AgentUplinkListenerCapacityRefusals",
        "AgentUplinkActorQueueNearCapacity",
        "AgentUplinkRotationStalled",
        "AgentUplinkHttpForwardAuthorizationUnavailable",
        "AgentUplinkCertificateExpiresSoon",
        "AgentUplinkCertificateExpiryImminent",
        "AgentUplinkRelayBuildsDiffer",
        "AgentUplinkRelayBuildUnidentified",
    }
)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise AssertionError(f"cannot read {path}: {error}") from error


def _rule_blocks(alerts: str) -> list[tuple[str, str]]:
    matches = list(ALERT_RE.finditer(alerts))
    blocks: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(alerts)
        blocks.append((match.group(1), alerts[match.start() : end]))
    return blocks


def check_bundle() -> tuple[int, int]:
    prometheus = _read(PROMETHEUS)
    targets = _read(TARGETS)
    alerts = _read(ALERTS)
    metrics_source = "\n".join(_read(source) for source in METRICS_SOURCES)

    source_metrics = set(METRIC_RE.findall(metrics_source))
    rule_metrics = set(METRIC_RE.findall(alerts))
    unknown_metrics = sorted(rule_metrics - source_metrics)
    assert not unknown_metrics, f"alert rules reference unexposed metrics: {unknown_metrics}"

    blocks = _rule_blocks(alerts)
    alert_names = [name for name, _ in blocks]
    assert blocks, "alerts.yml has no alert rules"
    assert len(alert_names) == len(set(alert_names)), "alert names must be unique"
    missing_alerts = sorted(REQUIRED_ALERTS - set(alert_names))
    assert not missing_alerts, f"required symptom coverage is missing: {missing_alerts}"

    for name, block in blocks:
        assert re.search(r"^\s+expr:\s+\S", block, re.MULTILINE), f"{name} has no expression"
        assert re.search(r"^\s+for:\s+\S", block, re.MULTILINE), f"{name} has no hold time"
        assert re.search(r"^\s+severity:\s+(?:critical|warning|info)\s*$", block, re.MULTILINE), (
            f"{name} has no supported severity"
        )
        for annotation in ("summary", "description", "runbook"):
            assert re.search(rf"^\s+{annotation}:\s+\S", block, re.MULTILINE), (
                f"{name} has no {annotation} annotation"
            )

    allowed_target_labels = frozenset({"job", "instance"})
    for metric, body in SELECTOR_RE.findall(alerts):
        labels = set(LABEL_RE.findall(body))
        allowed = allowed_target_labels | METRIC_LABELS.get(metric, frozenset())
        unknown_labels = sorted(labels - allowed)
        assert not unknown_labels, (
            f"{metric} selector uses labels that are not in the relay contract: {unknown_labels}"
        )

    assert "rule_files:" in prometheus, "prometheus.yml must load the alert rules"
    assert "/etc/prometheus/agent-uplink-alerts.yml" in prometheus, (
        "prometheus.yml must load the installed alert-rule path"
    )
    assert "job_name: agent-uplink-relay" in prometheus, "relay scrape job is missing"
    assert "/etc/prometheus/agent-uplink-relays.yml" in prometheus, (
        "prometheus.yml must use the relay target inventory"
    )
    assert "metrics_path: /metrics" in prometheus, "relay scrape path is missing"
    assert "127.0.0.1:9464" in targets, "target example must be a safe loopback example"
    assert not re.search(r"https?://|rediss?://|password|token", targets, re.IGNORECASE), (
        "target example must not contain URLs or credential-like material"
    )

    # A rule must not turn a relay's fixed aggregate labels into identity or
    # payload labels.  This catches accidental tenant/device/session selectors
    # without relying on a live scrape.
    forbidden_label_words = {"tenant", "device", "session", "connection", "stream", "request", "subject", "issuer", "token", "endpoint", "path", "url", "payload"}
    for metric, body in SELECTOR_RE.findall(alerts):
        labels = set(LABEL_RE.findall(body))
        assert not labels & forbidden_label_words, (
            f"{metric} selector includes an identity or payload label: {sorted(labels & forbidden_label_words)}"
        )

    return len(blocks), len(rule_metrics)


def main() -> int:
    try:
        alert_count, metric_count = check_bundle()
    except AssertionError as error:
        print(f"FAIL monitoring validation: {error}", file=sys.stderr)
        return 1
    print(f"PASS monitoring validation: {alert_count} alerts, {metric_count} relay metric families")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
