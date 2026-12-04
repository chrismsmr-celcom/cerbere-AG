import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, put, post, del } from '../../lib/api'
import { Button, ErrorNote, Field, Input, Panel, Select, useToast } from '../../components/ui'

type Config = { configured: boolean; provider?: string; model?: string; base_url?: string; enabled?: boolean; providers: string[] }
const DEFAULTS: Record<string, { model: string; base: string }> = {
  anthropic: { model: 'claude-3-5-haiku-latest', base: 'https://api.anthropic.com/v1' },
  claude: { model: 'claude-3-5-haiku-latest', base: 'https://api.anthropic.com/v1' },
  deepseek: { model: 'deepseek-chat', base: 'https://api.deepseek.com/v1' },
  groq: { model: 'llama-3.3-70b-versatile', base: 'https://api.groq.com/openai/v1' },
  openai: { model: 'gpt-4o-mini', base: 'https://api.openai.com/v1' },
  openrouter: { model: 'openai/gpt-4o-mini', base: 'https://openrouter.ai/api/v1' },
  ollama: { model: 'llama3.1', base: 'http://127.0.0.1:11434/v1' },
  custom: { model: '', base: '' },
}

export default function AIModels() {
  const toast = useToast()
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['llm-judge'], queryFn: () => get<Config>('/api/llm-judge') })
  const [provider, setProvider] = useState('deepseek')
  const [model, setModel] = useState('deepseek-chat')
  const [baseUrl, setBaseUrl] = useState('https://api.deepseek.com/v1')
  const [apiKey, setApiKey] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [initialized, setInitialized] = useState(false)
  useEffect(() => {
    if (!query.data || initialized) return
    const c = query.data
    if (c.configured) {
      setProvider(c.provider || 'deepseek'); setModel(c.model || ''); setBaseUrl(c.base_url || '')
      setEnabled(Boolean(c.enabled))
    }
    setInitialized(true)
  }, [query.data, initialized])
  const save = useMutation({
    mutationFn: () => put('/api/llm-judge', { provider, model, base_url: baseUrl, api_key: apiKey, keep_existing: !apiKey, enabled }),
    onSuccess: () => { setApiKey(''); qc.invalidateQueries({ queryKey: ['llm-judge'] }); toast('Provider configuration saved locally') },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const test = useMutation({
    mutationFn: () => post<{ ok: boolean; latency_ms?: number; error?: string }>('/api/llm-judge/test', {}),
    onSuccess: (r) => toast(r.ok ? `Connection successful · ${r.latency_ms} ms` : (r.error || 'Provider test failed'), r.ok ? 'ok' : 'error'),
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: () => del('/api/llm-judge'),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['llm-judge'] }); setApiKey(''); toast('Provider credentials deleted') },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const choose = (value: string) => {
    setProvider(value)
    setModel(DEFAULTS[value]?.model || '')
    setBaseUrl(DEFAULTS[value]?.base || '')
  }
  return <div className="space-y-4">
    <p className="max-w-3xl text-dim">Bring your own LLM provider. Credentials are encrypted in this self-hosted Cerbere installation. Judge requests are sent directly from your runtime to the provider; Cerbere does not proxy prompts.</p>
    {query.error && <ErrorNote message={(query.error as Error).message} />}
    <Panel title="LLM Judge provider">
      <div className="grid gap-4 p-4 md:grid-cols-2">
        <Field label="Provider">
          <Select value={provider} onChange={(e) => choose(e.target.value)} options={['anthropic','deepseek','groq','openai','openrouter','ollama','custom'].map((v) => ({ value: v, label: v === 'anthropic' ? 'Claude (Anthropic)' : v[0].toUpperCase()+v.slice(1) }))} />
        </Field>
        <Field label="Model"><Input value={model} onChange={(e) => setModel(e.target.value)} placeholder="Model identifier" /></Field>
        <div className="md:col-span-2"><Field label="API base URL" hint="Use the provider default or a self-hosted OpenAI-compatible endpoint."><Input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://..." /></Field></div>
        <div className="md:col-span-2"><Field label="API key" hint={query.data?.configured ? 'Leave blank to keep the currently stored key. The key is never displayed again.' : 'Stored encrypted; never returned by the settings API.'}><Input type="password" autoComplete="new-password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder={query.data?.configured ? '•••••••• (unchanged)' : 'Paste provider API key'} /></Field></div>
        <label className="flex items-center gap-2 text-[13px] text-dim md:col-span-2"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enable LLM Judge</label>
      </div>
      <div className="flex flex-wrap gap-2 border-t border-line px-4 py-3">
        <Button variant="primary" disabled={save.isPending || !model.trim() || !baseUrl.trim() || (!apiKey && !query.data?.configured)} onClick={() => save.mutate()}>{save.isPending ? 'Saving…' : 'Save provider'}</Button>
        <Button disabled={test.isPending || !query.data?.configured} onClick={() => test.mutate()}>{test.isPending ? 'Testing…' : 'Test connection'}</Button>
        {query.data?.configured && <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate()}>Delete credentials</Button>}
      </div>
    </Panel>
    <Panel title="Data and cost boundary">
      <div className="space-y-2 p-4 text-[13px] text-dim">
        <p>Provider API usage is billed by your provider to your account. Cerbere does not pay for inference.</p>
        <p>Prompts are scrubbed for common secrets before external judge calls. This is best-effort protection, not a guarantee that all sensitive data is removed.</p>
        <p>For Ollama or another local endpoint, keep the endpoint on your private network. Custom URLs are an administrator-controlled setting.</p>
      </div>
    </Panel>
  </div>
}
