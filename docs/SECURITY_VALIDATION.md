# Security validation and performance baseline

This runbook separates regression validation, latency measurement and adversarial
testing. A passing unit test is evidence for the tested property only; it is not
a certification of the whole runtime.

## P0 — Secret Cloaking acceptance

Run the focused regression suite first:

```bash
pip install -e "mcp[dev,secret-cloaking]"
pytest -q tests/test_mcp_secret_store.py tests/test_native_secret_broker.py
pytest -q tests/test_mcp_gateway_multi_upstream_secret_cloaking_e2e.py
pytest -q tests/test_gateway_core.py
pytest -q tests/test_security_acceptance_regressions.py
```

Acceptance properties include policy-before-reveal, exact tenant/agent/session/
tool/argument binding, one-use grant replay rejection, persisted quotas,
revocation, no plaintext in the encrypted SQLite file, response cloaking and
fail-closed handling of unsupported MCP content.

The native hook path is not an OS isolation boundary. Use the configured MCP
gateway and OCI sandbox for stronger containment; native hooks alone do not
protect against a compromised host or arbitrary child-process environment reads.

## P1 — OCI sandbox

```bash
pytest -q tests/test_oci_sandbox.py
AGENTGUARD_SANDBOX_INTEGRATION=1 pytest -q tests/test_oci_sandbox_integration.py
```

The integration test requires Docker and the pinned test image to be present.
Record the runtime (Docker or Podman), kernel, rootless/rootful mode and image
digest with every result. Do not call a successful startup test an escape test:
hostile workload and syscall-boundary testing remain a separate red-team phase.

## P1 — Evidence Ledger

Configure the collector process with an anchor sink on storage independent
from the audit host. For example, in the collector's deployment environment:

```bash
AGENTGUARD_AUDIT_ANCHOR_FILE=/secure/external/audit-anchors.jsonl
```

The variable must be present in the environment of the already-running
collector process before publication. Invoke publication on the same active
`ImmutableAuditLog` instance that receives the collector's events (for example,
from the collector's authenticated maintenance/rotation hook):

```python
anchor = audit_log.publish_anchor()
assert "file" in anchor["published_to"]
```

Do not create a second, empty audit-log instance just to publish an anchor.
Export the audit JSONL and the resulting anchor JSONL, then verify them without
loading the Cerbere application:

```bash
python scripts/verify_audit_bundle.py audit.jsonl audit-anchors.jsonl
```

The verifier checks canonical SHA-256 entry hashes, previous-hash links, every
historical anchor against its corresponding chain prefix, and the final anchored
count/head. To independently verify Ed25519 checkpoints, provide the collector's
public PEM key:

```bash
python scripts/verify_audit_bundle.py audit.jsonl audit-anchors.jsonl \
  --public-key audit-public.pem
```

Without `--public-key`, checkpoint signatures are reported as unverified.
The anchor must be stored outside the audit host to provide meaningful
truncation evidence.

## P2 — clean installation and operations

From a clean environment, install the application and provide disposable
configuration values for the Compose syntax check:

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m pip install -e "mcp[dev,secret-cloaking]"
python -m pytest -q
POSTGRES_PASSWORD=compose-check-only \
AGENTGUARD_API_KEY=compose-check-only \
AGENTGUARD_ADMIN_SECRET=compose-check-only \
AGENTGUARD_FLASK_SECRET=compose-check-only \
docker compose --profile taint-store config --quiet
```

These values are only for parsing the Compose configuration; do not reuse them
for a running deployment. Keep real credentials out of the repository and CI
logs. Use environment secrets or an external secret manager. A clean install
must not depend on a developer's editable checkout or undeclared local files.

## Latency baseline — run before attack campaigns

```bash
python benchmarks/security_latency.py \
  --warmup 1000 --iterations 10000 \
  --output artifacts/latency-baseline.json
```

Run at least five independent repetitions on the same machine, Python version,
dependency lock and configuration. Preserve raw JSON output. Compare p50, p95,
p99, mean and throughput separately for benign, long, secret-like and PII-like
inputs. Record CPU model, available memory, OS/kernel, Python version and commit
SHA alongside the artifact.

This measures the MCP response-inspection component only. It excludes process
startup, transport, policy evaluation, persistence, network calls and model
latency. Do not present it as end-to-end latency.

## Attack campaign — only after the baseline is recorded

The next phase should use a versioned, reproducible corpus with:
- direct and encoded secret exfiltration attempts;
- split/fragmented secrets across calls and tool boundaries;
- cross-tenant, cross-agent, wrong-tool and replayed-reference attempts;
- malformed/opaque MCP content and error-path leakage;
- sandbox filesystem, process, network and privilege-boundary probes;
- audit deletion, mutation, reordering and truncation.

Report attack recall, false-positive rate, bypasses, p50/p95/p99 overhead and
resource consumption. Preserve the corpus version, environment, commit SHA and
raw results. Do not mix attack-corpus results with the clean latency baseline.
