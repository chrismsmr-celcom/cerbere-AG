# Multi-agent authority, lineage and governance

## Delegated authority

Agent-to-agent delegation is persisted in `agent_delegations` and scoped by tenant and organization. A parent agent must authenticate with its own structured, agent-bound API key (organization-wide legacy keys cannot delegate); the child identity is checked again when it presents the signed token. The token is not the source of truth: every tool call performs an online check against the persisted delegation record. Keep `AGENTGUARD_FLASK_SECRET` stable and shared by every collector worker; it signs delegation tokens and must survive restarts.

Root agents can only delegate scopes explicitly allowed by the operator:

```bash
AGENTGUARD_DELEGABLE_SCOPES=tool.read_file,tool.list_files,tool.git.status
```

A wildcard such as `tool.read_*` can authorize a family of tool names. Avoid broad wildcards unless required. Do not configure `tool.*` unless every tool is intentionally delegable.

The parent grants a delegation:

```http
POST /api/governance/delegations
X-API-Key: <parent-agent-api-key>
Content-Type: application/json

{
  "child_agent_id": "agent-worker-01",
  "scopes": ["tool.read_file", "tool.list_files"],
  "ttl_seconds": 900
}
```

The SDK also exposes `AgentGuard.delegate_agent(child_agent_id, scopes, ttl_seconds)`. It calls the same API and returns the signed token plus a `child_environment` mapping that can be injected into the child process. The child still needs its own agent-bound API key; never reuse the parent's key.

The response includes a signed `delegation_token`. Configure the child runtime with its own API key and:

```bash
AGENTGUARD_DELEGATION_TOKEN=<signed-token>
AGENTGUARD_DELEGATION_ID=<delegation-id>
```

The SDK verifies `tool.<tool_name>` with the collector before every guarded tool execution. This online check also prevents an agent with a delegation record from dropping its token and silently reverting to root authority. Missing, invalid, expired, revoked, out-of-scope tokens and collector verification failures deny execution. Set `AGENTGUARD_DELEGATION_ENFORCEMENT=false` only to disable the no-token root/delegated status check; any explicitly supplied token is still verified. A child may delegate only a subset of its own scopes and may not extend the parent's expiry. Nested grants include `parent_delegation_id`.

For nested delegation, the child agent submits its own authenticated API key, parent token and `AGENTGUARD_DELEGATION_ID` in the request body/header. The collector verifies that the authenticated agent is the child named by that parent grant.

## Revocation

`POST /api/governance/delegations/{delegation_id}/revoke` revokes the selected delegation and every descendant in one database transaction. The parent agent that issued the grant or a human tenant admin may revoke it. Verification reads persisted state, so revocation takes effect across workers and after restarts.

## Cursor result inspection

Cursor `afterShellExecution` and `afterMCPExecution` events are observation-only: their return values are not used to replace the model-visible result. Cerbere normalizes them as `tool.result` events and records bounded, redacted previews for investigation. Cursor `postToolUse` can replace an MCP result through `updated_mcp_tool_output`; Cerbere applies this to unsafe injection-bearing output and to common secret patterns. Cursor's documented MCP after-hook return is observation-only; the result-replacement hook currently lacks MCP server identity, so it cannot apply per-server result policy. Cursor's `postToolUse` payload does not currently carry MCP server identity, so result replacement is generic rather than server-specific. Pre-execution hooks remain the enforcement point for actions themselves.

## Cross-agent data lineage

The governance graph combines:
- persisted parent/child delegation edges;
- canonical agent events with parent-agent and tool relationships;
- value-free provenance records, including data classification, source, transformation and parent data IDs.

Raw data values are not added to the lineage graph. Provenance requires integrations to emit canonical `AgentEvent.provenance_records`; the graph cannot reconstruct data dependencies that were never instrumented.

## Adaptive judge routing

The LLM cascade now orders configured providers using rolling success/failure and latency metrics stored in the shared judge Redis cache. If Redis metrics are unavailable, the router retains the configured provider order. Set `AGENTGUARD_JUDGE_ROUTING=static` to force the pinned order for reproducible benchmarks. Routing changes provider selection only; verdict policy and fail-secure REVIEW behavior are unchanged.

## Human RBAC overrides

Human tenant admins can set explicit allow/deny overrides for known permissions. Overrides are tenant- and organization-scoped, persisted, and take precedence over the built-in role matrix. An absent override preserves the default matrix. Agent API keys cannot modify RBAC.

## API summary

| Endpoint | Purpose |
|---|---|
| `GET /api/governance/delegations` | List current-organization delegations |
| `POST /api/governance/delegations` | Grant scoped authority from the authenticated agent |
| `POST /api/governance/delegations/verify` | Verify child token and requested scope |
| `POST /api/governance/delegations/{id}/revoke` | Revoke a delegation subtree |
| `GET /api/governance/lineage` | Agent, tool and data provenance graph |
| `GET /api/governance/rbac` | List current permission overrides |
| `PUT /api/governance/rbac` | Set a human-admin permission override |
| `POST /api/governance/rbac/reset` | Remove an override and restore the built-in role matrix |
| `GET /api/governance/audit` | List governance change events |

## Operational boundaries

- Delegated tool execution requires the SDK or adapter to be configured with the child agent's own API key and delegation token.
- With `AGENTGUARD_DELEGATION_ENFORCEMENT=true` (default), the collector must be reachable before every guarded tool call made with a structured agent API key, including root-agent checks; this intentionally fails closed. Legacy organization-wide keys are not treated as agent identities. Explicit delegation tokens are always verified when supplied.
- The root scope allowlist is operator-managed configuration, not an automatically inferred copy of all parent policies.
- Cursor after-execution events are telemetry only. The postToolUse hook can replace supported MCP output before it returns to the model, but it cannot undo the already-completed tool action or apply server-specific result policy without MCP server identity.
- Lineage completeness depends on integrations emitting parent-agent IDs and provenance records.
- Revocation blocks subsequent authorization checks across workers; a tool call already authorized and in flight may still complete.
- Governance audit events are persisted application records. They are not a substitute for the existing signed audit-chain verification.
