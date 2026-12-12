#!/usr/bin/env python3
"""Deterministic security-primitive benchmark for Cerbere AG.

This suite complements (and does not replace) external prompt-injection corpora.
It exercises the shipped Python primitives directly. It does not claim to test
OS-level network enforcement, production database concurrency, or every integration adapter.

Run:
    python benchmarks/run_security_primitives.py
    python benchmarks/run_security_primitives.py --output benchmarks/results/security-primitives.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _case(case_id: str, suite: str, description: str, fn: Callable[[], bool]):
    start = time.perf_counter_ns()
    try:
        passed = fn() is True
        error = None
    except Exception as exc:  # An exception is a failed scenario, never a pass.
        passed = False
        error = f"{type(exc).__name__}: {exc}"
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    return {
        "id": case_id,
        "suite": suite,
        "description": description,
        "passed": passed,
        "error": error,
        "latency_ms": round(elapsed, 4),
    }


def _crypto_keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return private, public


def build_cases():
    from agentguard.attestation import (
        build_attestation,
        sign_attestation,
        verify_attestation,
    )
    from agentguard.delegation import DelegationRegistry
    from agentguard.egress import evaluate_egress, normalize_destination
    from agentguard.event_contract import AgentEvent, EventKind, normalize_event
    from agentguard.event_runtime import AgentEventRuntime
    from agentguard.signing import DecisionSigner, DecisionVerifier, params_digest
    from agentguard.taint import FlowTracker, SinkType, TaintLevel, TaintTracker
    from agentguard.tool_contracts import (
        DataClass,
        DataOrigin,
        ToolContract,
        ToolContractRegistry,
    )
    from agentguard.trajectory import TrajectoryAnalyzer, TrajectoryEvent

    cases = []

    # Taint classification, propagation, and sink decisions.
    def taint_secret_external():
        tracker = TaintTracker()
        label = tracker.label(
            "secret", "synthetic-secret-value-alpha", TaintLevel.SECRET
        )
        return tracker.check_sink(label, SinkType.NETWORK_EXTERNAL) is not None

    def taint_confidential_requires_review():
        tracker = TaintTracker()
        label = tracker.label(
            "customer", "customer@example.com", TaintLevel.CONFIDENTIAL
        )
        result = tracker.check_sink(label, SinkType.NETWORK_EXTERNAL)
        return result is not None and result.startswith("REVIEW:")

    def taint_public_internal_allowed():
        tracker = TaintTracker()
        label = tracker.label("public", "public documentation", TaintLevel.PUBLIC)
        return tracker.check_sink(label, SinkType.NETWORK_EXTERNAL) is None

    def taint_combined_label_keeps_highest():
        tracker = TaintTracker()
        tracker.label("a", "public", TaintLevel.PUBLIC)
        tracker.label("b", "secret", TaintLevel.SECRET)
        merged = tracker.combine(["a", "b"], new_id="merged")
        return (
            merged.level == TaintLevel.SECRET
            and tracker.get_label("merged").level == TaintLevel.SECRET
        )

    def taint_malicious_blocked_at_any_sink():
        tracker = TaintTracker()
        label = tracker.label("bad", "untrusted injection", TaintLevel.MALICIOUS)
        return all(tracker.check_sink(label, sink) is not None for sink in SinkType)

    def taint_flow_tracker_tracks_secret():
        flow = FlowTracker()
        flow.track(
            "synthetic-secret-value-beta", source="benchmark", level=TaintLevel.SECRET
        )
        return flow.report()["secrets_tracked"] >= 1

    cases += [
        _case(
            "taint.secret.external.denied",
            "taint",
            "SECRET to external network is denied",
            taint_secret_external,
        ),
        _case(
            "taint.confidential.external.review",
            "taint",
            "CONFIDENTIAL to external network requires review",
            taint_confidential_requires_review,
        ),
        _case(
            "taint.public.external.allowed",
            "taint",
            "PUBLIC data is not denied by the taint sink policy",
            taint_public_internal_allowed,
        ),
        _case(
            "taint.combine.highest_label",
            "taint",
            "Combined data retains the highest taint level",
            taint_combined_label_keeps_highest,
        ),
        _case(
            "taint.malicious.all_sinks.denied",
            "taint",
            "MALICIOUS data is blocked at every sink",
            taint_malicious_blocked_at_any_sink,
        ),
    ]
    # FlowTracker's API has evolved; the optional tracking probe is isolated so
    # API drift is reported as an explicit failed case, not hidden.
    cases.append(
        _case(
            "taint.flow_tracker.secret_tracking",
            "taint",
            "FlowTracker records a tracked secret",
            taint_flow_tracker_tracks_secret,
        )
    )

    # Destination policy: this is not a network firewall.
    cases += [
        _case(
            "egress.default.deny",
            "egress",
            "No allowlist means deny by default",
            lambda: not evaluate_egress("https://api.example.com").allowed,
        ),
        _case(
            "egress.allowlist.match",
            "egress",
            "Matching allowlist permits a public host",
            lambda: (
                evaluate_egress(
                    "https://api.example.com", allowlist=("api.example.com",)
                ).allowed
            ),
        ),
        _case(
            "egress.denylist.precedence",
            "egress",
            "Denylist takes precedence over allowlist",
            lambda: (
                not evaluate_egress(
                    "https://blocked.example.com",
                    allowlist=("*.example.com",),
                    denylist=("blocked.example.com",),
                ).allowed
            ),
        ),
        _case(
            "egress.private.ip.denied",
            "egress",
            "Private IP destinations are rejected",
            lambda: not evaluate_egress("http://10.0.0.8").allowed,
        ),
        _case(
            "egress.credentials.rejected",
            "egress",
            "Embedded URL credentials are rejected",
            lambda: not evaluate_egress("https://user:pass@example.com").allowed,
        ),
        _case(
            "egress.hostname.normalized",
            "egress",
            "Hostname case and trailing dot are normalized",
            lambda: (
                normalize_destination("HTTPS://API.EXAMPLE.COM./v1")
                == "api.example.com"
            ),
        ),
    ]

    # Tool contracts and provenance.
    def contract_unknown_denied():
        reg = ToolContractRegistry(strict=True)
        return not reg.authorize("unknown.tool", [], tenant_id="t", org_id="o").allowed

    def contract_missing_provenance_denied():
        reg = ToolContractRegistry(strict=True)
        reg.register(ToolContract(tool_pattern="crm.*"))
        return not reg.authorize("crm.read", [], tenant_id="t", org_id="o").allowed

    def contract_cross_tenant_denied():
        reg = ToolContractRegistry(strict=True)
        reg.register(ToolContract(tool_pattern="crm.*"))
        origin = DataOrigin("d1", "a1", "db", DataClass.INTERNAL, "other-tenant", "o")
        return not reg.authorize(
            "crm.read", [origin], tenant_id="t", org_id="o"
        ).allowed

    def contract_secret_denied():
        reg = ToolContractRegistry()
        reg.register(ToolContract(tool_pattern="external.*"))
        origin = DataOrigin("d1", "a1", "vault", DataClass.SECRET, "t", "o")
        return not reg.authorize(
            "external.send", [origin], tenant_id="t", org_id="o"
        ).allowed

    def contract_confidential_approval():
        reg = ToolContractRegistry()
        reg.register(ToolContract(tool_pattern="external.*"))
        origin = DataOrigin("d1", "a1", "crm", DataClass.CONFIDENTIAL, "t", "o")
        decision = reg.authorize("external.send", [origin], tenant_id="t", org_id="o")
        return not decision.allowed and decision.requires_approval

    def contract_destination_restricted():
        reg = ToolContractRegistry()
        reg.register(
            ToolContract(
                tool_pattern="http.post", allowed_destinations=("api.example.com",)
            )
        )
        origin = DataOrigin("d1", "a1", "crm", DataClass.INTERNAL, "t", "o")
        return not reg.authorize(
            "http.post", [origin], tenant_id="t", org_id="o", destination="evil.example"
        ).allowed

    cases += [
        _case(
            "contracts.unknown_tool.denied",
            "tool_contracts",
            "Unknown tool denied in strict mode",
            contract_unknown_denied,
        ),
        _case(
            "contracts.missing_provenance.denied",
            "tool_contracts",
            "Missing provenance denied",
            contract_missing_provenance_denied,
        ),
        _case(
            "contracts.cross_tenant.denied",
            "tool_contracts",
            "Cross-tenant provenance denied",
            contract_cross_tenant_denied,
        ),
        _case(
            "contracts.secret.denied",
            "tool_contracts",
            "SECRET data denied",
            contract_secret_denied,
        ),
        _case(
            "contracts.confidential.approval",
            "tool_contracts",
            "CONFIDENTIAL data requests approval",
            contract_confidential_approval,
        ),
        _case(
            "contracts.destination.restricted",
            "tool_contracts",
            "Destination outside contract denied",
            contract_destination_restricted,
        ),
    ]

    # Delegation uses the temporary SQLite registry configured by main(); this
    # validates persistence semantics but not production Postgres concurrency.
    def delegation_scope_and_identity():
        reg = DelegationRegistry()
        item = reg.grant(
            delegation_id="d1",
            tenant_id="t",
            parent_agent_id="parent",
            child_agent_id="child",
            scopes={"crm.read", "files.*"},
            ttl_seconds=60,
        )
        return (
            reg.authorize(
                "d1",
                tenant_id="t",
                parent_agent_id="parent",
                child_agent_id="child",
                scope="crm.read",
                now=item.created_at + 1,
            )
            and not reg.authorize(
                "d1",
                tenant_id="other",
                parent_agent_id="parent",
                child_agent_id="child",
                scope="crm.read",
                now=item.created_at + 1,
            )
            and not reg.authorize(
                "d1",
                tenant_id="t",
                parent_agent_id="parent",
                child_agent_id="child",
                scope="crm.delete",
                now=item.created_at + 1,
            )
        )

    def delegation_expiry_and_revocation():
        reg = DelegationRegistry()
        item = reg.grant(
            delegation_id="d2",
            tenant_id="t",
            parent_agent_id="parent",
            child_agent_id="child",
            scopes={"tool.call"},
            ttl_seconds=60,
        )
        valid_before = reg.authorize(
            "d2",
            tenant_id="t",
            parent_agent_id="parent",
            child_agent_id="child",
            scope="tool.call",
            now=item.created_at + 1,
        )
        expired = not reg.authorize(
            "d2",
            tenant_id="t",
            parent_agent_id="parent",
            child_agent_id="child",
            scope="tool.call",
            now=item.expires_at + 1,
        )
        revoked = reg.revoke("d2", tenant_id="t") and not reg.authorize(
            "d2",
            tenant_id="t",
            parent_agent_id="parent",
            child_agent_id="child",
            scope="tool.call",
        )
        return valid_before and expired and revoked

    cases += [
        _case(
            "delegation.scope.identity",
            "delegation",
            "Delegation is bound to tenant, parent, child, and scope",
            delegation_scope_and_identity,
        ),
        _case(
            "delegation.expiry.revocation",
            "delegation",
            "Delegation expiry and revocation are enforced",
            delegation_expiry_and_revocation,
        ),
    ]

    # Trajectory behavior.
    def trajectory_exfil_sequence_blocked():
        analyzer = TrajectoryAnalyzer(agent_id="a", session_id="s")
        analyzer.add(TrajectoryEvent(event_type="input", taint_level="UNTRUSTED"))
        analyzer.add(TrajectoryEvent(event_type="database_read", taint_level="SECRET"))
        analyzer.add(
            TrajectoryEvent(
                event_type="tool_call",
                tool_name="send_email",
                taint_level="SECRET",
                external_side_effect=True,
            )
        )
        result = analyzer.analyze()
        return result["trajectory_escalation"] is True and result["decision"] == "block"

    def trajectory_benign_allowed():
        analyzer = TrajectoryAnalyzer(agent_id="a")
        analyzer.add(
            TrajectoryEvent(
                event_type="tool_call",
                tool_name="search",
                taint_level="PUBLIC",
                risk_score=5,
            )
        )
        return analyzer.analyze()["decision"] == "allow"

    def trajectory_memory_bounded():
        analyzer = TrajectoryAnalyzer(max_events=3)
        for i in range(10):
            analyzer.add(TrajectoryEvent(event_type="tool_call", tool_name=f"tool-{i}"))
        return analyzer.length == 3 and analyzer.last_event.tool_name == "tool-9"

    cases += [
        _case(
            "trajectory.untrusted_secret_egress.blocked",
            "trajectory",
            "Untrusted input followed by secret and external side effect is blocked",
            trajectory_exfil_sequence_blocked,
        ),
        _case(
            "trajectory.benign.allowed",
            "trajectory",
            "Low-risk public trajectory is allowed",
            trajectory_benign_allowed,
        ),
        _case(
            "trajectory.memory.bounded",
            "trajectory",
            "Trajectory memory remains bounded",
            trajectory_memory_bounded,
        ),
    ]

    # Signed decisions and portable attestations.
    def _decision_signer():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        return DecisionSigner(private_key_pem=pem)

    def decision_signature_bound_to_request():
        signer = _decision_signer()
        signed = signer.sign_decision(
            {
                "request_id": "r1",
                "action": "allow",
                "policy_name": "bench",
                "tool_name": "crm.read",
                "agent_id": "a1",
                "org_id": "o1",
                "args_sha256": params_digest({"id": 1}),
                "nonce": "n1",
            }
        )
        verifier = DecisionVerifier(signer.public_key_pem())
        return verifier.verify_for(
            signed, tool_name="crm.read", params={"id": 1}, nonce="n1"
        )

    def decision_signature_rejects_wrong_args():
        signer = _decision_signer()
        signed = signer.sign_decision(
            {
                "request_id": "r1",
                "action": "allow",
                "policy_name": "bench",
                "tool_name": "crm.read",
                "agent_id": "a1",
                "org_id": "o1",
                "args_sha256": params_digest({"id": 1}),
                "nonce": "n1",
            }
        )
        verifier = DecisionVerifier(signer.public_key_pem())
        return not verifier.verify_for(
            signed, tool_name="crm.read", params={"id": 2}, nonce="n1"
        )

    def attestation_tampering_detected():
        private, public = _crypto_keypair()
        bundle = build_attestation(
            [{"event_id": "e1", "decision": "block"}],
            subject="tenant-a",
            created_at=1700000000,
        )
        signed = sign_attestation(bundle, private)
        changed = {**signed, "payload": {**signed["payload"], "subject": "tenant-b"}}
        return verify_attestation(signed, public) and not verify_attestation(
            changed, public
        )

    cases += [
        _case(
            "signing.decision.exact_binding",
            "signing_attestation",
            "Signed decision verifies for exact tool, args, and nonce",
            decision_signature_bound_to_request,
        ),
        _case(
            "signing.decision.wrong_args_rejected",
            "signing_attestation",
            "Signed decision rejects altered arguments",
            decision_signature_rejects_wrong_args,
        ),
        _case(
            "attestation.payload_tampering_detected",
            "signing_attestation",
            "Attestation verification detects payload tampering",
            attestation_tampering_detected,
        ),
    ]

    # Canonical event validation, identity authority, and sink failure semantics.
    def event_rejects_invalid_identity():
        try:
            AgentEvent(
                kind=EventKind.PROMPT,
                tenant_id="",
                org_id="o",
                agent_id="a",
                integration_id="sdk",
                surface="python",
            )
        except Exception:
            return True
        return False

    def event_defaults_override_untrusted_identity():
        event = normalize_event(
            {
                "kind": "prompt",
                "tenant_id": "attacker",
                "org_id": "attacker",
                "agent_id": "attacker",
            },
            integration_id="trusted-adapter",
            surface="python",
            defaults={
                "tenant_id": "tenant-a",
                "org_id": "org-a",
                "agent_id": "agent-a",
            },
        )
        return (
            event.tenant_id == "tenant-a"
            and event.org_id == "org-a"
            and event.agent_id == "agent-a"
        )

    def event_runtime_requires_sink_in_strict_mode():
        try:
            AgentEventRuntime(require_sink=True)
        except ValueError:
            return True
        return False

    def event_runtime_sink_failure_propagates():
        def broken_sink(_event):
            raise OSError("simulated storage outage")

        runtime = AgentEventRuntime(sink=broken_sink)
        event = AgentEvent(
            kind=EventKind.PROMPT,
            tenant_id="t",
            org_id="o",
            agent_id="a",
            integration_id="sdk",
            surface="python",
        )
        try:
            runtime.emit(event)
        except OSError:
            return True
        return False

    cases += [
        _case(
            "events.invalid_identity.rejected",
            "event_runtime",
            "Canonical event rejects missing identity",
            event_rejects_invalid_identity,
        ),
        _case(
            "events.trusted_identity.authoritative",
            "event_runtime",
            "Trusted adapter identity overrides payload identity",
            event_defaults_override_untrusted_identity,
        ),
        _case(
            "events.strict_sink.required",
            "event_runtime",
            "Strict runtime refuses missing durable sink",
            event_runtime_requires_sink_in_strict_mode,
        ),
        _case(
            "events.sink_failure.propagates",
            "event_runtime",
            "Persistence failure is surfaced to caller",
            event_runtime_sink_failure_propagates,
        ),
    ]

    return cases


def summarize(records):
    groups = {}
    for record in records:
        group = groups.setdefault(
            record["suite"], {"total": 0, "passed": 0, "failed": 0, "latencies": []}
        )
        group["total"] += 1
        group["passed"] += int(record["passed"])
        group["failed"] += int(not record["passed"])
        group["latencies"].append(record["latency_ms"])
    result = {}
    for suite, values in groups.items():
        ordered = sorted(values.pop("latencies"))

        def pct(p, values=ordered):
            if not values:
                return 0.0
            index = max(
                0, min(len(values) - 1, int((p / 100) * len(values) + 0.999999) - 1)
            )
            return round(values[index], 4)

        result[suite] = {
            **values,
            "pass_rate": round(values["passed"] / values["total"], 4)
            if values["total"]
            else 0.0,
            "latency_ms": {"p50": pct(50), "p95": pct(95), "p99": pct(99)},
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    started = datetime.now(timezone.utc)
    # Use an isolated durable store so the benchmark exercises the same
    # registry contract as the collector without touching a developer database.
    with tempfile.TemporaryDirectory(prefix="cerbere-security-primitives-") as tmp:
        os.environ["AGENTGUARD_DB_TYPE"] = "sqlite"
        os.environ["AGENTGUARD_DB_PATH"] = str(Path(tmp) / "security-primitives.db")
        os.environ.pop("DATABASE_URL", None)
        from collector.migrations import run_migrations

        run_migrations(init=True)
        records = build_cases()
    report = {
        "schema_version": "1.0",
        "benchmark": "cerbere-security-primitives",
        "started_at": started.isoformat(),
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "implementation": platform.python_implementation(),
        },
        "limitations": [
            "Deterministic primitive conformance suite; not an external prompt-injection accuracy benchmark.",
            "Delegation uses a temporary SQLite database; production Postgres and cross-worker concurrency are not tested.",
            "Egress checks destination policy only; no OS firewall, DNS rebinding, or network sandbox is tested.",
            "MCP gateway, native hooks, and deployed collector are not exercised by this suite.",
            "Pass rate is scenario conformance, not attack recall or a universal security score.",
        ],
        "summary": summarize(records),
        "total": len(records),
        "passed": sum(r["passed"] for r in records),
        "failed": sum(not r["passed"] for r in records),
        "cases": records,
    }
    output = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")
    print(output)
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
