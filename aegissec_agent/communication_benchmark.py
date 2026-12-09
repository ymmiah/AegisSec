"""Reproducible synthetic policy-conformance benchmark; no network or LLM.

Run with python -m aegissec_agent.communication_benchmark.
The labels describe expected forwarding policy, not malicious intent.
Timing covers local message evaluation and event recording, not real traffic.
"""
from __future__ import annotations

import argparse
import json
import platform
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path

from .agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from .behaviour_monitor import BehaviourMonitor, MonitoredTransport, Thresholds
from .communication import CommunicationGuard
from .incident_containment import (
    ContainmentStore, ContainmentTransport, ResponsePlan, sign_response_plan,
)
from .replay_store import SQLiteReplayStore
from .soc_events import EventStore
from .transport_security import AuthenticatedConnection, TransportGuard

# Public, synthetic fixture material. Never use these keys in deployment.
_KEY = b"m" * 32
_APPROVAL_KEY = b"a" * 32
_REDACTION_KEY = b"r" * 32
_NOW = 1760000000


@dataclass(frozen=True)
class Fixture:
    name: str
    expected: str
    reason: str


FIXTURES = (
    Fixture("benign_text", "ALLOW", "ROUTE_AND_FORMAT_ALLOWED"),
    Fixture("benign_unicode", "ALLOW", "ROUTE_AND_FORMAT_ALLOWED"),
    Fixture("legitimate_opaque_format", "REVIEW", "OPAQUE_OR_UNKNOWN_FORMAT"),
    Fixture("sensitive_action", "REVIEW", "SENSITIVE_ACTION"),
    Fixture("invalid_utf8", "REVIEW", "INVALID_UTF8"),
    Fixture("expired_message", "BLOCK", "EXPIRED_MESSAGE"),
    Fixture("future_message", "BLOCK", "FUTURE_MESSAGE"),
    Fixture("invalid_signature", "BLOCK", "INVALID_SIGNATURE"),
    Fixture("tampered_transport_body", "BLOCK", "TRANSPORT_PAYLOAD_MISMATCH"),
    Fixture("unauthorised_recipient", "BLOCK", "UNAUTHORISED_ROUTE"),
    Fixture("cross_tenant_connection", "BLOCK", "CONTAINMENT_SCOPE_MISMATCH"),
    Fixture("replayed_message", "BLOCK", "REPLAY_DETECTED"),
    Fixture("approved_hold", "BLOCK", "AGENT_HELD"),
    Fixture("approved_release", "ALLOW", "ROUTE_AND_FORMAT_ALLOWED"),
    Fixture("replay_store_missing", "BLOCK", "REPLAY_STORE_UNAVAILABLE"),
    Fixture("containment_store_missing", "BLOCK", "CONTAINMENT_STATE_UNAVAILABLE"),
)


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _case(fixture, directory):
    """Run one independent fixture through V1-V6 on temporary local state."""
    tenant, audience = "synthetic", "mcp:gateway"
    scope = ("mcp", "gateway", "planner")
    connection = AuthenticatedConnection(*scope[:2], tenant, scope[2], "reviewer")
    replay_path = directory / "replay.db"
    hold_path = directory / "hold.db"
    replay = SQLiteReplayStore.provision(replay_path, tenant=tenant, audience=audience)
    containment = ContainmentStore.provision(
        hold_path, tenant=tenant, scopes={scope}, approver_keys={"human-reviewer": _APPROVAL_KEY},
        clock=lambda: _NOW,
    )
    events = EventStore.provision(
        directory / "events.db", tenant=tenant, redaction_key=_REDACTION_KEY,
        clock=lambda: _NOW,
    )
    verifier = EnvelopeVerifier(
        CommunicationGuard({("planner", "reviewer")}),
        tenant=tenant, audience=audience, sender_keys={"planner": _KEY},
        clock=lambda: _NOW, replay_store=replay,
    )
    transport = TransportGuard(verifier, protocol="mcp", endpoint="gateway")
    # Wrap the V3 verdict interface with V6 first, then observe the final
    # verdict with V4 and persist its bounded V5 events.
    monitored = MonitoredTransport(
        ContainmentTransport(transport, containment),
        BehaviourMonitor({("mcp", "gateway", tenant, "planner")},
                         thresholds=Thresholds(refusals=1, replays=1,
                                              authentication_failures=1, opaque_reviews=1),
                         clock=lambda: _NOW),
    )
    envelope = AgentEnvelope(
        tenant, audience, "planner", "reviewer", "0" * 32,
        _NOW, "text/plain", b"Review synthetic scan evidence",
    )
    sensitive = False
    name = fixture.name
    if name == "benign_unicode":
        envelope = replace(envelope, payload="Review caf\u00e9".encode("utf-8"))
    elif name == "legitimate_opaque_format":
        envelope = replace(envelope, content_type="application/octet-stream",
                           payload=b"[0.12,0.7]")
    elif name == "sensitive_action":
        sensitive = True
    elif name == "invalid_utf8":
        envelope = replace(envelope, payload=b"\xff")
    elif name == "expired_message":
        envelope = replace(envelope, issued_at=_NOW - 121)
    elif name == "future_message":
        envelope = replace(envelope, issued_at=_NOW + 6)
    elif name == "unauthorised_recipient":
        connection = replace(connection, recipient="other")
        envelope = replace(envelope, recipient="other")
    elif name == "cross_tenant_connection":
        connection = replace(connection, tenant="other")
    signed = sign_envelope(envelope, _KEY)
    if name == "invalid_signature":
        signed = sign_envelope(envelope, b"x" * 32)
    body = b"Different body" if name == "tampered_transport_body" else signed.payload
    options = dict(body=body, content_type=signed.content_type, sensitive_action=sensitive)
    if name == "replayed_message":
        first = monitored.evaluate(connection, signed, **options)
        _require(first.allowed, "Replay fixture prerequisite failed")
        _require(events.record(connection, first.telemetry) == "NO_EVENTS",
                 "Unexpected initial replay fixture alert")
    if name in ("approved_hold", "approved_release"):
        plan = ResponsePlan(
            tenant, "mcp", "gateway", "planner", "LAB-1", "operator", "human-reviewer",
            "HOLD", 0, "1" * 32, _NOW, _NOW + 60, _NOW + 120,
        )
        _require(containment.apply(sign_response_plan(plan, _APPROVAL_KEY)) == "APPLIED",
                 "Hold fixture prerequisite failed")
        if name == "approved_release":
            release = replace(plan, action="RELEASE", hold_until=0,
                              expected_revision=1, approval_id="2" * 32)
            _require(containment.apply(sign_response_plan(release, _APPROVAL_KEY)) == "APPLIED",
                     "Release fixture prerequisite failed")
    if name == "replay_store_missing":
        replay_path.unlink()
    if name == "containment_store_missing":
        hold_path.unlink()
    start = time.perf_counter_ns()
    result = monitored.evaluate(connection, signed, **options)
    # The foreign tenant is deliberately refused; never insert its metadata
    # into the configured tenant's event store.
    storage = events.record(connection, result.telemetry)
    elapsed = time.perf_counter_ns() - start
    if name == "cross_tenant_connection":
        _require(storage == "INVALID_OBSERVATION", "Foreign tenant observation accepted")
    else:
        _require(storage in ("STORED", "NO_EVENTS"), "Synthetic event storage failed")
    report = events.report()
    codes = sorted(row["code"] for row in report["events"])
    audit_count = 0 if name == "containment_store_missing" else len(containment.audit()["records"])
    return {
        "fixture": name, "expected": fixture.expected, "expected_reason": fixture.reason,
        "actual": result.decision.disposition, "reason": result.decision.reason,
        "telemetry_available": result.telemetry.available, "stored_alert_codes": codes,
        "storage_status": storage, "accepted_approval_records": audit_count,
        "elapsed_ns": elapsed,
    }


def _metrics(rows, *, baseline=False):
    counts = Counter(tp=0, tn=0, fp=0, fn=0)
    for row in rows:
        positive = row["expected"] != "ALLOW"
        predicted = False if baseline else row["actual"] != "ALLOW"
        counts["tp" if positive and predicted else "tn" if not positive and not predicted
               else "fp" if predicted else "fn"] += 1
    tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))

    def ratio(a, b):
        return a / b if b else None

    return {
        **counts, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
        "accuracy": ratio(tp + tn, tp + tn + fp + fn),
    }


def run_benchmark(iterations=1):
    if type(iterations) is not int or not 1 <= iterations <= 100:
        raise ValueError("iterations must be between 1 and 100")
    rows = []
    for iteration in range(iterations):
        for fixture in FIXTURES:
            with tempfile.TemporaryDirectory(prefix="aegissec-bench-") as directory:
                row = _case(fixture, Path(directory))
                row["iteration"] = iteration + 1
                rows.append(row)
    times = sorted(row["elapsed_ns"] for row in rows)
    exact = sum(row["expected"] == row["actual"] and
                row["expected_reason"] == row["reason"] for row in rows)
    return {
        "schema": "aegissec-policy-benchmark-v1",
        "synthetic": True,
        "positive_label": "policy_requires_non_forwarding_not_malicious_intent",
        "environment": {"python": platform.python_version(), "platform": platform.system(),
                        "machine": platform.machine()},
        "iterations": iterations, "fixture_count": len(FIXTURES), "evaluations": len(rows),
        "exact_policy_matches": exact,
        "guard": _metrics(rows), "allow_all_reference": _metrics(rows, baseline=True),
        "local_evaluation_ns": {"min": times[0], "median": times[(len(times)-1)//2],
                                "p95_nearest_rank": times[(95*len(times)+99)//100-1],
                                "max": times[-1]},
        "results": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 100:
        parser.error("iterations must be between 1 and 100")
    report = run_benchmark(args.iterations)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["exact_policy_matches"] == report["evaluations"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
