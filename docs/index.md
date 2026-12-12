# Cerbere AG

Cerbere is a self-hosted runtime security and observability layer for autonomous agents. It evaluates tool actions, enforces policy, tracks sensitive data and records evidence.

This documentation describes what Cerbere enforces, where integrations observe or intercept agent activity, and the operational limits that matter when deploying it.

## Start here

- [Quickstart](QUICKSTART.md) — run Cerbere and connect an agent.
- [Self-hosting](SELF_HOSTING.md) — deploy the collector, dashboard, PostgreSQL and Redis.
- [Coding-agent integrations](coding-agent-integrations.md) — configure Claude Code, Cursor and Codex hooks.
- [MCP gateway](mcp-gateway-decision-bridge.md) — enforce calls routed through MCP upstreams.

## Security capabilities

| Capability | Purpose |
|---|---|
| Runtime decisions | Allow, block or hold tool actions for approval before execution. |
| Data classification | Track sensitive and untrusted data through guarded flows. |
| Result inspection | Inspect supported tool outputs before returning them to an agent. |
| Secret Cloaking | Replace explicitly registered secrets at supported integration boundaries. |
| Signed decisions | Bind decisions to authenticated identities and action parameters. |
| Audit evidence | Record and verify security-relevant events. |

## Understand the boundaries

Cerbere only controls events that reach a configured SDK guard, native hook or MCP gateway. Native hook coverage differs by host. MCP gateway inspection applies only to traffic routed through that gateway. Read the relevant integration guide and [security primitives](SECURITY_PRIMITIVES.md) before relying on a control in production.

Multi-agent delegation, durable authority propagation, complete cross-agent lineage and hierarchical revocation remain active implementation areas unless explicitly marked shipped in the [implementation roadmap](agent-infrastructure-roadmap.md).

## Development

- [Repository](https://github.com/christopherdikesa/cerbere-AG)
- [Issue tracker](https://github.com/christopherdikesa/cerbere-AG/issues)
- [Release and change history](https://github.com/christopherdikesa/cerbere-AG/releases)
