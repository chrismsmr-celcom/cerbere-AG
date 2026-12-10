# Security primitives: implementation and operator visibility

This document is the operator-facing inventory for the security primitives in
Cerbere AG. It separates SDK primitives, collector enforcement, and dashboard
observability. A Python unit test proves a primitive's local behavior; it does
not prove that every production request passes through it.

## Primitive inventory

| Primitive | Code surface | Current guarantee / boundary | Dashboard visibility |
|---|---|---|---|
| Canonical agent events | `agentguard/event_contract.py`, `agentguard/event_runtime.py` | Normalized event contract and runtime helpers. Enforcement depends on the adapter emitting the event. | Feed, traces, and event views where the collector receives the event. |
| Unified decision engine | `agentguard/decision_engine.py`, `policy/` | Central policy evaluation. Each integration must call it; direct/unrouted host actions are outside coverage. | Policies, feed, approvals, decisions. |
| Data taint and provenance | `agentguard/taint.py`, `agentguard/tool_contracts.py` | Labels and origin metadata can constrain tool use. Provenance must be supplied and propagated by the integration. | Flow and Agent Graph visualize recorded flows; they are not a substitute for configuring provenance. |
| Telemetry masking and incident vault | `agentguard/masking.py`, `agentguard/vault.py` | Span masking redacts recognized values before collector transmission; IncidentVault seals values only during an explicitly opened incident. Neither prevents a raw secret from entering model context or provides general-purpose just-in-time credential resolution. | No general Secret Cloaking management surface is shipped. Incident reveal is a separate audited incident workflow. |
| Tool contracts | `agentguard/tool_contracts.py` | Strict registry denies unknown tools; checks provenance, tenant/org boundary, data classes, and destination patterns. | No dedicated contract-management screen is currently documented. Do not imply contracts can be configured in the dashboard unless that UI is shipped. |
| Delegation | `agentguard/delegation.py` | In-memory reference registry with scope, tenant, parent/child, expiry, and revocation checks. It is not durable or shared across processes. | No dedicated delegation-management screen is currently documented. |
| Egress policy | `agentguard/egress.py` | Destination normalization and allow/deny evaluation. Not an OS firewall, DNS-rebinding defense, or network sandbox. | No dedicated egress-policy management screen is currently documented. |
| Trajectory analysis | `agentguard/trajectory.py` | Bounded in-memory sequence analysis for escalation and privilege-risk signals. | Feed/trace evidence only when the integration emits the relevant events. |
| Signed decisions | `agentguard/signing.py` | Ed25519 signatures bind decisions to request/action fields when supplied; runtime verification requires expiry. Persistent signing key required outside explicit local development. | Decisions and audit evidence; key management is an operator deployment concern. |
| Immutable audit ledger | `agentguard/audit.py`, `collector/audit_routes.py` | SHA-256 chained append-only events. PostgreSQL uses a shared advisory writer lock across processes/replicas; file-only JSONL uses an OS process lock on one host. Configured PostgreSQL failures and required checkpoint-signing failures are fail-closed. External anti-truncation anchoring still depends on a separately configured anchor. | Audit stats, query and chain verification endpoints; degraded state and checkpoint failure counters are exposed by the audit log status. |
| Attestation bundles | `agentguard/attestation.py` | Canonical JSON digest and optional Ed25519 signature verification. | No dedicated attestation explorer is currently documented. |
| MCP Gateway | `collector/mcp_gateway.py`, `mcp/` | Governs traffic routed through the configured gateway. The default taint registry is process-local and partitioned by tenant+org; an optional encrypted Redis backend shares taints and bounded fragment history across gateway instances/restarts. Redis must use `noeviction`; backend errors and saturation fail closed. Direct upstream connections bypass the gateway. | Integrations/Connect plus received events and decisions. |
| Secret Cloaking | `agentguard/integrations/native_secret_cloaking.py`, `agentguard/integrations/native_secret_broker.py`, MCP gateway `mcp/gateway_secret_cloaking.py`, `agentguard/secret_store.py` | Experimental native-hook controls inspect explicitly configured environment values: Claude Code rewrites supported PostToolUse results and supports a single-reference PreToolUse JIT resolution path through `updatedInput`; Codex withholds secret-bearing PostToolUse results; Cursor checks pre-tool inputs. The separate MCP gateway supports encrypted references, signed grants, environment and sandbox-isolated file bindings. None of these paths provides universal secret discovery or OS-level isolation. | Native filtering uses `AGENTGUARD_SECRET_ENV_VARS`; Claude JIT uses `AGENTGUARD_NATIVE_SECRET_BINDINGS` plus encrypted-store and Ed25519 key settings; gateway bindings are configured in gateway config. No dashboard management surface. |
| Native coding-agent hooks | `agentguard/integrations/hooks.py`, `agentguard/integrations/codex_hooks.py` | Claude Code, Cursor and Codex adapters are experimental. Pre-tool checks fail closed in enforce mode. Output cloaking is host-specific and only covers supported events. | Connect snippets and resulting events; no claim of complete host coverage. |

## Important implementation boundaries

- The delegation registry currently stores state in process memory. Do not use it
  as a durable multi-worker authorization source until a persistent backend and
  cross-process tests exist.
- The MCP gateway taint registry defaults to process memory. Its namespace is
  tenant+org (not per agent/session) so agents in one organization share egress
  provenance; this avoids a second agent bypassing a taint recorded by the first.
  When `AGENTGUARD_TAINT_REDIS_URL` and `AGENTGUARD_TAINT_ENCRYPTION_KEY` are
  configured, an encrypted Redis backend shares taints and bounded fragment
  observations across workers/restarts. Use a dedicated Redis instance with
  `maxmemory-policy noeviction`; connection, storage and capacity failures fail
  closed. Fragment detection is bounded by the configured observation count and
  TTL; do not claim unlimited or complete SDK FlowTracker parity. When a scope
  reaches capacity, response inspection returns no result to the agent.
- The audit ledger uses PostgreSQL as its canonical shared chain when a database
  URL is configured. A PostgreSQL advisory lock serializes head reads, checkpoint
  signing and writes across replicas. If PostgreSQL is configured but unavailable,
  the logger refuses startup or writes; it does not silently fork the chain into
  a local file. File-only JSONL mode uses an OS lock and is suitable only for
  processes sharing the same host and backup path. Required checkpoint-signing
  failures block persistence and set the audit status to degraded.
- Egress checks are application-level policy helpers. Enforce network isolation
  separately at the container, host, firewall, or service-mesh layer.
- Tool contracts only protect calls that invoke the registry. A contract
  definition sitting unused does not protect an execution path.
- Trajectory analysis is context for a decision, not proof that every event in
  an agent's execution was observed.
- Attestation verification validates the bundle's digest and signature. It does
  not establish that the source events were truthful or complete.
- Dashboard visualizations show evidence collected by Cerbere. They do not
  imply that every primitive has a dashboard configuration surface.
- Native Secret Cloaking is experimental and source-explicit. It inspects only
  operator-selected environment values at supported native hook boundaries.
  Claude Code has an experimental one-reference PreToolUse JIT path that
  resolves only after policy authorization and returns the value to the host
  through `updatedInput`; host transcript/debug retention has not been audited.
  Claude Code result replacement and Codex result withholding have different
  semantics; Codex does not resolve JIT references, and Cursor has no post-tool
  result filter. The MCP gateway's encrypted store and signed grants are a
  separate execution path. None of these controls is universal discovery or
  OS-level interception; see [the Secret Cloaking threat model]
  (SECRET_CLOAKING_THREAT_MODEL.md).

## Required change checklist

For every new security primitive or enforcement feature:

1. Add or update unit tests for allow, deny, malformed input, expiry/revocation,
   tenant isolation, and failure behavior as applicable.
2. Add an integration test proving the collector, SDK, gateway, or hook actually
   invokes the primitive on the execution path.
3. Add a dashboard surface for configuration and/or operational visibility.
   If configuration is intentionally code/environment-only, say so in the UI.
4. Add an operator guide with defaults, required environment variables,
   limitations, and a reproducible example.
5. Update `AGENT_INTEGRATIONS.md`, the README, and the changelog when coverage
   or user-visible behavior changes.
6. Run Python tests, dashboard tests/build, and the self-hosted smoke test before
   describing the feature as ready.

## Local test command

Run the focused primitive regression suite:

```bash
pytest -q tests/test_security_primitives.py tests/test_trajectory_security.py
```

Then run the full repository CI test commands before merging. These tests have
not been executed by this documentation change alone.
