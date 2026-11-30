# Cerbere AG security benchmark

This directory contains two complementary benchmark tracks. They must not be merged into one headline score.

## 1. Prompt-injection detection

Use `run_public_benchmark.py` against a frozen corpus created by `prepare_external.py`.

Primary configurations:
- **R0:** Regex only.
- **R1:** Regex + ML.
- **LLM Judge:** excluded from the primary comparison.

The prompt benchmark reports detection metrics. It does not measure taint propagation, destination policy, delegation, signatures, event persistence, or adapter enforcement.

## 2. Deterministic security primitives

Run from the repository root:

```bash
python benchmarks/run_security_primitives.py
python benchmarks/run_security_primitives.py --output benchmarks/results/security-primitives.json
pytest -q tests/test_security_benchmark.py
```

The runner currently exercises:
- Taint classification, label propagation, sink decisions, and FlowTracker secret tracking.
- Egress destination normalization, default-deny, allowlist/denylist behavior, and rejection of private destinations/embedded credentials.
- Tool contract behavior: unknown tools, missing provenance, tenant boundaries, secret data, confidential approval, and destination restrictions.
- Delegation scope, identity, expiry, and revocation.
- Trajectory escalation, benign behavior, and bounded memory.
- Ed25519 decision binding and signed attestation tamper detection.
- Canonical event validation, trusted identity defaults, strict sink requirements, and persistence error propagation.

Each scenario is a conformance assertion against the current implementation. An exception is a failed case, never a detection success. The JSON report includes each scenario, its error (if any), latency, per-suite pass counts, environment metadata, and explicit limitations.

## Interpretation and limitations

- The deterministic suite's pass rate is **not** attack recall, precision, or a universal security score.
- The egress module implements destination policy. It is not an OS firewall or network sandbox; DNS rebinding and actual socket-level enforcement are outside this suite.
- DelegationRegistry is currently in-memory. Persistence and cross-process consistency are not established by these tests.
- This runner does not exercise the deployed MCP gateway, native agent hooks, or a live collector deployment. Those require integration tests in isolated environments.
- External prompt-injection corpora and deterministic primitive scenarios have different labels and denominators. Publish their metrics separately.
- Do not tune detection rules against a frozen holdout. If a frozen evaluation set is used for tuning, it is no longer a blind holdout and a new freeze is required.

## Current status

The runner and its harness tests have been added, but this change has **not yet been executed in a local checkout or CI**. No passing benchmark result is claimed by this document. Run the commands above, inspect every failed case, and only then record a baseline.
