# Secret Cloaking: threat model and data-flow design

**Status: opt-in MCP gateway capability plus experimental native-hook output cloaking; limited source and host coverage, not universal Secret Cloaking.**

The current multi-upstream MCP gateway integrates an encrypted SQLite secret store in `agentguard/secret_store.py`, Ed25519-signed one-use resolution grants, explicit environment-variable and protected file bindings, identity/upstream scoping, result cloaking, and just-in-time argument reinjection after the shared policy decision. File bindings require an OCI-sandboxed upstream and a source file outside its mounted workspace; POSIX source files must not grant group/other access. The supported execution boundary remains the configured MCP gateway path.

**Current limitations:** source registration is explicit. File bindings do not intercept arbitrary filesystem access and are isolated from the upstream only by the configured OCI sandbox boundary. Native hooks currently inspect only explicitly configured environment-variable values: Claude Code can rewrite supported PostToolUse output and has an experimental single-reference PreToolUse JIT path; Codex can withhold a secret-bearing PostToolUse result; Cursor has pre-execution input checks only. Native hooks do not cover every host event. The Claude Code JIT hook reuses the encrypted store and signed grants, accepts one complete argument leaf per call, and requires enforcement mode; it returns plaintext to the Claude Code host in `updatedInput`. The host transcript/debug retention behavior for rewritten inputs has not been independently audited. Because native hook source values are available in the host process environment, other child processes may also inherit them; literal-value rejection does not stop arbitrary shell expansion or exfiltration. This native path is therefore a model-context exposure reduction experiment, not a boundary against a malicious agent, tool or compromised host. Use the MCP gateway with its configured OCI sandbox for stronger isolation; do not use native JIT as the sole control for production credentials. The gateway process necessarily holds plaintext briefly during authorized resolution. Only supported textual MCP result content is transformed; opaque binary content is not searched for registered secrets. Windows ACLs are not inspected. Key rotation/KMS, retention cleanup and multi-replica coordination beyond the shared SQLite database are not implemented. Do not describe this as universal or production-certified Secret Cloaking.

This document defines the security boundary and implementation requirements for Secret Cloaking in Cerbere AG. The objective is to let an agent work with a protected resource without placing the underlying credential or secret value in the model-visible context.

Secret Cloaking is not the same as redacting telemetry. It is a controlled transformation at the agent/tool boundary, with narrowly authorized restoration immediately before a permitted operation.

## 1. Security objective

An agent may need to use a database password, API token, private key, customer identifier or other sensitive value to complete a task. Cerbere should:

1. Detect sensitive values at trusted source boundaries.
2. Replace each value with an opaque reference before content reaches the model.
3. Preserve enough structure for the agent to reason about and refer to the value.
4. Restore the original value only after policy authorization, immediately before an explicitly permitted tool operation.
5. Prevent the original value from entering prompts, model transcripts, ordinary logs, traces, approval descriptions or audit events.
6. Record provenance and every reveal/reinjection decision without recording the plaintext.

The security objective is **reduce exposure**, not claim that a model can never infer, reconstruct or misuse a secret.

## 2. Existing implementation: what it does and does not provide

Cerbere already has useful building blocks, but they do not yet implement Secret Cloaking:

| Existing component | Current role | Missing for Secret Cloaking |
|---|---|---|
| `agentguard/taint.py` | Pattern-based classification and in-process tracking of sensitive values; default rules can deny secret data at external sinks | Does not replace values in model-visible tool results or provide a scoped secret-reference registry |
| `agentguard/masking.py` | Redacts sensitive strings in spans before collector transmission; HMAC tokens are irreversible in default `redact` mode | Operates on telemetry payloads, not as a universal prompt/tool-result transformation |
| `agentguard/vault.py` | Incident-only sealed capture: SDK encrypts to a collector-held public key; a human administrator can reveal during the incident TTL | Not a general-purpose runtime secret store and not a just-in-time reinjection service |
| Native hooks | Normalize selected host events, authorize pre-tool actions, reject configured raw secrets in tool arguments, and apply host-specific result handling | Claude Code rewrites supported PostToolUse results and has an experimental PreToolUse JIT reference resolver; Codex withholds a secret-bearing PostToolUse result; Cursor has no result hook in this adapter. Native JIT does not isolate inherited environment values from other host child processes. Coverage is experimental and environment-source-only |
| MCP gateway | Can enforce calls routed through the gateway | Cannot protect direct tool, shell, filesystem or provider paths that bypass it |

**Important:** enabling span masking or incident capture does not mean secrets are hidden from the model. Native hook cloaking is an explicit-value filter for configured environment variables, not universal interception of file/environment reads. It only changes supported model-visible tool results; it does not scrub earlier host telemetry, logs or other side channels.

## 3. Threat model

### Assets to protect

- API keys, bearer tokens, passwords, private keys and connection strings.
- Customer and employee data classified as confidential.
- Secret-to-resource mappings and the authority to resolve them.
- Provenance: where a value came from, which agent/session received a reference, and which operation caused a reveal.

### Trust boundaries

1. **Source boundary:** filesystem, environment, credential provider, database, MCP server, browser or tool output.
2. **Cloaking boundary:** trusted local runtime or sidecar that detects, classifies and replaces sensitive values.
3. **Model boundary:** prompts, context windows, transcripts, model provider APIs and model-generated text. Treat this as an exposure boundary, even when the model is locally hosted.
4. **Policy boundary:** Cerbere Policy Engine and authenticated agent identity. The model must not be the authority that grants access.
5. **Execution boundary:** the tool adapter that resolves an opaque reference immediately before the downstream operation.
6. **Evidence boundary:** logs, spans, events, approvals and audit storage. Evidence must contain references and metadata, not plaintext.
7. **Administrative boundary:** human-controlled secret registration, rotation, revocation and exceptional reveal.

### Adversary capabilities

Assume an agent or model may:

- Follow malicious instructions in a file, webpage, tool response or retrieved document.
- Ask to print, summarize, encode, split, transform or transmit a secret.
- Attempt to use a placeholder outside its intended tool, tenant, agent or session.
- Replay an old reference after expiry or revocation.
- Cause errors, retries, timeouts or partial tool execution.
- Put secret-like content in tool arguments, filenames, environment values, nested JSON, logs or output fields.

Also consider a compromised or misconfigured adapter, a malicious MCP server, an untrusted subagent, and an operator with excessive reveal permissions.

### Out of scope / residual risks

- A secret already exposed to the model before the cloaking boundary cannot be made secret again.
- A value the model independently knows or can derive from public information cannot be protected by tokenization.
- A compromised host process with access to the secret and resolver may read plaintext in memory.
- A tool legitimately receiving a secret can still misuse, persist or exfiltrate it after execution. Destination controls and least privilege remain necessary.
- A hook cannot cover host events it does not receive. A gateway cannot cover direct connections that bypass it.

## 4. Target data flow

```text
Trusted source (file / env / vault / MCP result)
        |
        v
Source adapter captures value + provenance
        |
        v
Classifier + taint policy
        |
        v
Secret Registry (opaque reference -> protected value)
        |
        +----> model receives content with opaque placeholder only
        |
        v
Agent proposes tool call containing placeholder
        |
        v
Authenticate agent + resolve target tool/field + evaluate policy
        |
        +---- DENY / approval pending / expired / wrong scope -> no resolution
        |
        v
Resolve reference in trusted execution adapter
        |
        v
Downstream tool receives plaintext only in authorized argument
        |
        v
Redact outputs, errors and telemetry; emit reference + decision evidence
```

The resolver must sit as close as possible to the actual tool invocation. Resolving placeholders in a prompt, transcript, general model context or broad process environment defeats the purpose.

## 5. Reference and registry requirements

An opaque reference should be unguessable and carry no secret-derived information. A suggested logical record:

- `reference_id`: cryptographically random identifier, not a reversible encoding of the secret.
- `tenant_id` and `org_id`: trusted identity from authenticated context.
- `agent_id` and optional `session_id`: scope of use.
- `source_type`, `source_id` and provenance metadata.
- `classification`: SECRET or CONFIDENTIAL, with policy tags.
- `allowed_tools` and optionally allowed argument paths / destinations.
- `created_at`, `expires_at`, `revoked_at`, and rotation/version metadata.
- Encrypted value and encryption-key reference; never plaintext in durable storage.

The placeholder must not be treated as a bearer credential. Possessing its string alone must not authorize resolution. Every resolution must independently authenticate the caller and evaluate policy.

Do not use a stable HMAC of the plaintext as the public reference. Stable secret-derived tokens can leak equality information across tenants, sessions or logs. Prefer random, scoped identifiers; if correlation is required, keep it in protected metadata.

## 6. Just-in-time reinjection contract

A resolution request should bind at least:

- authenticated tenant, organization, agent and session;
- reference ID and reference version;
- exact tool identity and argument path;
- action/request ID and authorization-attempt ID;
- expiry and one-time or bounded-use semantics where appropriate.

The execution adapter must:

1. Parse the tool request and identify references in supported argument fields.
2. Reject unknown, expired, revoked, cross-tenant, cross-agent or wrong-session references.
3. Ask the Policy Engine to authorize the exact tool, destination and data classification.
4. Complete any required human approval before resolution.
5. Resolve only the approved references and argument paths.
6. Keep plaintext in the narrowest possible memory scope and avoid copying it into generic logs or error strings.
7. Execute the tool and clear transient buffers where practical.
8. Emit an evidence event containing reference IDs, provenance, policy decision, tool identity, outcome and timestamps — never the plaintext.

A tool call that mixes authorized and unauthorized references must fail as a whole unless an explicit partial-resolution contract is designed and tested. Default to atomic failure.

## 7. Failure behavior

| Condition | Required behavior |
|---|---|
| Classifier uncertain | Keep the value cloaked or deny the operation; never silently expose it |
| Registry unavailable | Do not resolve; return a bounded, non-sensitive error |
| Policy engine unavailable | Fail closed for resolution |
| Approval pending / denied / timed out | Do not resolve |
| Reference expired or revoked | Reject resolution |
| Tenant, agent, session or tool scope mismatch | Reject and emit a security event without the value |
| Encryption/decryption failure | Reject; do not fall back to plaintext |
| Logging or evidence failure | Never log plaintext as a fallback; apply an explicit fail-closed policy for the protected operation |
| Tool execution failure after resolution | Redact exception text and outputs before they enter model context or telemetry |

The user-facing error should identify the failed reference or policy decision without echoing the underlying value.

## 8. Required security tests

Before describing Secret Cloaking as production-ready, add tests for:

- Plaintext absent from the model-visible result, prompt, transcript fixture, logs, spans, approval payload and audit event.
- Nested objects, arrays, dictionary keys, multiline values and multiple secrets in one payload.
- Secret fragments, common encodings and normalization variants.
- Cross-tenant, cross-org, cross-agent, cross-session and wrong-tool reference replay.
- Expiry, revocation, rotation and one-time-use behavior.
- Missing registry, collector, policy engine, encryption key and approval service.
- Partial failure and retries without duplicate or stale resolution.
- Output/error redaction after a tool receives the authorized value.
- Concurrent resolution and race conditions.
- No plaintext in exception messages, debug output, metrics labels or crash reports.

Tests must exercise real adapter paths, not only the registry helper in isolation.

## 9. Delivery sequence

1. **Contract and threat model:** define source adapters, placeholder format, registry schema, trust boundaries and resolution contract.
2. **Local prototype:** begin with a process-local reference registry and exact tool/argument scope. Add encrypted storage and a controlled source/tool adapter before treating the prototype as a protected runtime boundary.
3. **Policy integration:** bind resolution to agent identity, tenant, tool, argument path, approval and signed decision.
4. **Adapter coverage:** integrate one host/tool path at a time; document exactly which reads and writes are intercepted.
5. **Adversarial validation:** test prompt injection, replay, cross-scope access, encoding, output leakage, concurrency and failure modes.
6. **Operational readiness:** add key rotation, revocation, audit visibility, retention, backup/recovery and incident procedures.

Do not start with a claim of universal support. A narrow, verifiable boundary is safer than a broad hook that misses direct access paths.

## 10. Decisions still required before implementation

- Which first source boundary is supported: environment variables, selected files, MCP read results, or a dedicated credential provider?
- Which first execution boundary can resolve references without exposing plaintext to the model?
- Is the initial registry process-local, sidecar-local or collector-backed?
- What is the default scope: agent + session + tool, with explicit policy expansion?
- Which operations require one-time resolution, and which require short-lived reusable access?
- What is the retention and recovery policy for encrypted values?

These are implementation decisions, not capabilities already present in Cerbere AG.
