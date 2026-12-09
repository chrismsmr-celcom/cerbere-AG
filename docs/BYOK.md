# Bring your own LLM (BYOK)

Cerbere AG is fully self-hosted: collector, dashboard, database and runtime are
operated inside the customer's infrastructure. The LLM Judge supports customer-
owned provider credentials. Cerbere does not operate an inference proxy and does
not pay provider inference charges.

## Request path

1. The runtime applies local rules and secret scrubbing.
2. The LLM Judge sends the scrubbed classification input directly to the configured
   provider endpoint from the runtime process.
3. The provider returns a structured verdict.
4. Cerbere's local Policy Engine remains authoritative and decides ALLOW, DENY or
   REVIEW. An LLM response cannot override deterministic policy rules.

The dashboard's **Settings → AI Models** page stores provider settings in the
customer's own Cerbere database. Provider API keys are encrypted at rest. The
collector automatically creates one Fernet encryption key on first use and stores
it at `/data/agentguard-secrets-encryption.key` (the persistent `agentguard_data`
volume in Docker Compose). It is shared by all workers and reused after restarts.
The key is never included in the dashboard or normal settings responses.
Connection tests send a fixed harmless test message, not an agent prompt.

## Encryption key operations

No customer action is required. The installation creates and persists its
encryption key automatically when the first BYOK credential is saved.

For managed deployments, operators may provide a Fernet key through
`AGENTGUARD_SECRETS_ENCRYPTION_KEY`, or set
`AGENTGUARD_SECRETS_KEY_FILE` to a writable persistent file path. The default
file location must be on persistent storage shared by every collector worker.
Back up the key separately from the database. If both the database and its
matching key are not restored together, saved provider credentials cannot be
decrypted. Never delete or regenerate this file while credentials are stored,
and never expose it to the dashboard browser or commit it to source control.

## Runtime direct configuration

For SDK/runtime processes, you can either provide the provider key directly in the
agent process environment, or let the runtime fetch the encrypted-at-rest setting
from your own self-hosted collector. In the latter case, set the collector URL and
the agent's existing Cerbere API key plus a separate `AGENTGUARD_LLM_JUDGE_CONFIG_TOKEN`; the collector returns the provider settings
over the customer's private deployment, and the runtime then calls the provider
directly. The separate config token prevents an ordinary agent API key alone from
retrieving the organization's provider credential. Restart the agent runtime after
changing the provider configuration so it reloads the latest settings. Prompts are never sent to the collector for inference.

Dashboard-managed configuration (runtime fetch):

```dotenv
AGENTGUARD_USE_LLM_JUDGE=true
AGENTGUARD_COLLECTOR_URL=http://127.0.0.1:8080
AGENTGUARD_API_KEY=<agent-api-key-created-in-your-dashboard>
AGENTGUARD_LLM_JUDGE_CONFIG_TOKEN=<same-random-token-configured-on-the-collector>
```

Alternatively, direct provider environment configuration:

```dotenv
AGENTGUARD_USE_LLM_JUDGE=true
AGENTGUARD_JUDGE_PROVIDER=deepseek
AGENTGUARD_JUDGE_API_KEY=<your-provider-key>
AGENTGUARD_JUDGE_MODEL=deepseek-chat
# Optional; use only for custom or self-hosted OpenAI-compatible endpoints.
AGENTGUARD_JUDGE_BASE_URL=https://api.deepseek.com/v1
AGENTGUARD_LLM_TIMEOUT=8
```

The runtime makes the HTTP request directly to the provider. The collector is not
an inference proxy. For this direct environment configuration, the key belongs
in the runtime's secret manager or protected environment, not in source control.

## Supported providers

| Provider | Provider identifier | Example model | API protocol |
|---|---|---|---|
| Anthropic Claude | `anthropic` (or `claude`) | `claude-3-5-haiku-latest` | Anthropic Messages |
| DeepSeek | `deepseek` | `deepseek-chat` | OpenAI-compatible |
| Groq | `groq` | `llama-3.3-70b-versatile` | OpenAI-compatible |
| OpenAI | `openai` | `gpt-4o-mini` | OpenAI-compatible |
| OpenRouter | `openrouter` | `openai/gpt-4o-mini` | OpenAI-compatible |
| Ollama | `ollama` | `llama3.1` | OpenAI-compatible |
| Custom | `custom` | provider-defined | OpenAI-compatible |

For local Ollama, set a private endpoint such as
`http://127.0.0.1:11434/v1`. Do not expose local model endpoints publicly.

## Data, responsibility and costs

- Provider inference charges, quotas, retention and terms are between the customer
  and the provider. Cerbere does not pay these charges.
- When a cloud provider is selected, the judge input leaves the customer's
  infrastructure and is sent to that provider. The customer chooses and authorizes
  that transfer.
- For a strict no-external-data-egress deployment, use a local model endpoint
  (for example Ollama or a compatible vLLM endpoint) and keep it on a private
  network.
- Secret scrubbing covers common credential patterns. It is best-effort and is
  not a guarantee that all sensitive information is removed.
- Provider outages, invalid credentials and timeouts return UNAVAILABLE. The
  policy layer must preserve its configured fail-secure behavior; do not treat
  provider failure as an ALLOW verdict.

## Security notes

- Use a distinct provider key for Cerbere and scope it to the minimum required
  permissions and budget.
- Rotate keys at the provider and update the local configuration.
- Restrict dashboard access to trusted administrators.
- Back up the encryption key independently. Restoring the database without the
  matching encryption key makes saved credentials unusable.
- Custom base URLs are powerful administrator settings. Only point them at
  endpoints you control or explicitly trust.
