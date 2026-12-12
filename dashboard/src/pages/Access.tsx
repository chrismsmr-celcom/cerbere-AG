import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { del, get, post, put } from '../lib/api'
import { Button, ErrorNote, Panel, useToast } from '../components/ui'

type Delegation = {
  delegation_id: string; parent_agent_id: string; child_agent_id: string
  scopes: string[]; expires_at: number; created_at: number
  parent_delegation_id: string | null; revoked_at: number | null; active: boolean
}
type Provenance = { data_id: string; parent_data_ids: string[]; classification: string; source: string; transformation: string }
type Lineage = {
  event_id: string; trace_id: string | null; parent_agent_id: string | null
  agent_id: string; delegation_id: string | null; event_kind: string
  tool_name: string | null; data_ids: string[]; provenance: Provenance[]; created_at: number
}
type PermissionCatalog = { permissions: string[]; roles: string[] }
type Override = { permission: string; effect: 'allow' | 'deny' }

export default function Access() {
  const qc = useQueryClient()
  const toast = useToast()
  const [parent, setParent] = useState('')
  const [child, setChild] = useState('')
  const [scopes, setScopes] = useState('tools.read, tools.write')
  const [ttl, setTtl] = useState('3600')
  const [parentDelegation, setParentDelegation] = useState('')
  const [promoteAgentId, setPromoteAgentId] = useState('')
  const [userId, setUserId] = useState('')
  const [selectedPermission, setSelectedPermission] = useState('')
  const [effect, setEffect] = useState<'allow' | 'deny'>('deny')
  const [overrides, setOverrides] = useState<Override[]>([])

  const delegations = useQuery({
    queryKey: ['security', 'delegations'],
    queryFn: () => get<{ delegations: Delegation[]; can_manage: boolean }>('/api/security/delegations'),
  })
  const lineage = useQuery({
    queryKey: ['security', 'lineage'],
    queryFn: () => get<{ events: Lineage[] }>('/api/security/lineage'),
  })
  const catalog = useQuery({
    queryKey: ['security', 'access-catalog'],
    queryFn: () => get<PermissionCatalog>('/api/security/access'),
  })
  const userAccess = useQuery({
    queryKey: ['security', 'user-access', userId],
    queryFn: () => get<{ overrides: Override[] }>(`/api/security/access/users/${encodeURIComponent(userId)}`),
    enabled: userId.trim().length > 0 && !catalog.isError,
  })
  const create = useMutation({
    mutationFn: () => post('/api/security/delegations', {
      parent_agent_id: parent.trim(), child_agent_id: child.trim(),
      scopes: scopes.split(',').map((s) => s.trim()).filter(Boolean),
      ttl_seconds: Number(ttl),
      ...(parentDelegation.trim() ? { parent_delegation_id: parentDelegation.trim() } : {}),
    }),
    onSuccess: () => {
      toast('Delegation created.')
      setParent(''); setChild('')
      qc.invalidateQueries({ queryKey: ['security', 'delegations'] })
    },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const revoke = useMutation({
    mutationFn: (id: string) => post(`/api/security/delegations/${encodeURIComponent(id)}/revoke`, {}),
    onSuccess: () => {
      toast('Delegation and descendants revoked.')
      qc.invalidateQueries({ queryKey: ['security', 'delegations'] })
    },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const promote = useMutation({
    mutationFn: () => del(`/api/security/delegations/requirements/${encodeURIComponent(promoteAgentId.trim())}`),
    onSuccess: () => {
      toast('Agent promoted to independent root identity.')
      setPromoteAgentId('')
    },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const saveAccess = useMutation({
    mutationFn: () => put(`/api/security/access/users/${encodeURIComponent(userId)}`, { overrides }),
    onSuccess: () => {
      toast('User permissions updated.')
      qc.invalidateQueries({ queryKey: ['security', 'user-access', userId] })
    },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const active = useMemo(() => (delegations.data?.delegations || []).filter((d) => d.active).length, [delegations.data])

  useEffect(() => {
    const rows = userAccess.data?.overrides || []
    setOverrides(rows.map((x) => ({ permission: x.permission, effect: x.effect })))
  }, [userAccess.data])

  const loadUserAccess = () => { void userAccess.refetch() }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-medium text-paper">Multi-agent authority</h2>
        <p className="mt-1 text-sm text-dim">Grant least-privilege scopes, inspect execution lineage and manage human permissions.</p>
      </div>

      <Panel>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line p-4">
          <div><h3 className="font-medium text-paper">Delegations</h3><p className="text-xs text-dim">{active} active grants · revocation cascades to descendants</p></div>
          <span className="text-xs text-faint">{delegations.data?.delegations.length || 0} total</span>
        </div>
        {delegations.data?.can_manage && (
        <div className="grid gap-3 p-4 md:grid-cols-2">
          <label className="text-xs text-dim">Parent agent ID<input value={parent} onChange={(e) => setParent(e.target.value)} className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-paper" /></label>
          <label className="text-xs text-dim">Child agent ID<input value={child} onChange={(e) => setChild(e.target.value)} className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-paper" /></label>
          <label className="text-xs text-dim md:col-span-2">Scopes (comma-separated; add delegations:delegate to permit sub-delegation)<input value={scopes} onChange={(e) => setScopes(e.target.value)} className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-paper" /></label>
          <label className="text-xs text-dim">TTL seconds<input type="number" min="1" max="2592000" value={ttl} onChange={(e) => setTtl(e.target.value)} className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-paper" /></label>
          <label className="text-xs text-dim">Parent delegation ID (for a sub-delegation)<input value={parentDelegation} onChange={(e) => setParentDelegation(e.target.value)} className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-paper" /></label>
          <div className="flex items-end"><Button disabled={!parent.trim() || !child.trim() || !scopes.trim() || create.isPending} onClick={() => create.mutate()}>Create delegation</Button></div>
        </div>
        )}
        {delegations.data?.can_manage && (
          <div className="flex flex-wrap items-end gap-2 border-t border-line p-4">
            <label className="min-w-[220px] flex-1 text-xs text-dim">Promote agent to independent root (only after all incoming grants are revoked or expired)
              <input value={promoteAgentId} onChange={(e) => setPromoteAgentId(e.target.value)} className="mt-1 w-full rounded border border-line bg-ink px-3 py-2 text-sm text-paper" />
            </label>
            <Button variant="danger" disabled={!promoteAgentId.trim() || promote.isPending} onClick={() => promote.mutate()}>Promote to root</Button>
          </div>
        )}
        {delegations.isError && <div className="px-4 pb-3"><ErrorNote message={(delegations.error as Error).message} /></div>}
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-xs">
            <thead className="text-faint"><tr className="border-y border-line">{['Parent → child', 'Scopes', 'Expires', 'Status', ''].map((h) => <th key={h} className="px-4 py-2 font-normal">{h}</th>)}</tr></thead>
            <tbody>{(delegations.data?.delegations || []).map((d) => <tr key={d.delegation_id} className="border-b border-line/60">
              <td className="px-4 py-3 font-mono text-paper">{d.parent_agent_id} → {d.child_agent_id}<div className="text-faint">{d.delegation_id.slice(0, 12)}</div></td>
              <td className="px-4 py-3 text-dim">{d.scopes.join(', ')}</td>
              <td className="px-4 py-3 text-dim">{new Date(d.expires_at * 1000).toLocaleString()}</td>
              <td className="px-4 py-3" style={{ color: d.active ? 'var(--color-allow)' : 'var(--color-block)' }}>{d.active ? 'Active' : d.revoked_at ? 'Revoked' : 'Expired'}</td>
              <td className="px-4 py-3 text-right">{d.active && delegations.data?.can_manage && <Button variant="danger" disabled={revoke.isPending} onClick={() => revoke.mutate(d.delegation_id)}>Revoke tree</Button>}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </Panel>

      <Panel>
        <div className="border-b border-line p-4"><h3 className="font-medium text-paper">Cross-agent lineage</h3><p className="text-xs text-dim">Value-free event edges: parent → child → tool → opaque data IDs.</p></div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-xs">
            <thead className="text-faint"><tr className="border-b border-line">{['Agent chain', 'Event / tool', 'Data IDs', 'Trace / grant', 'Time'].map((h) => <th key={h} className="px-4 py-2 font-normal">{h}</th>)}</tr></thead>
            <tbody>{(lineage.data?.events || []).map((e) => <tr key={e.event_id} className="border-b border-line/60">
              <td className="px-4 py-3 font-mono text-paper">{e.parent_agent_id ? e.parent_agent_id + ' → ' : ''}{e.agent_id}</td>
              <td className="px-4 py-3 text-dim">{e.event_kind}{e.tool_name ? ' · ' + e.tool_name : ''}</td>
              <td className="px-4 py-3 text-dim">{e.provenance?.map((p) => `${p.data_id.slice(0, 16)} ← ${p.parent_data_ids.map((id) => id.slice(0, 16)).join(', ') || 'source'} [${p.classification}]`).join(' · ') || e.data_ids.join(', ') || '—'}</td>
              <td className="px-4 py-3 font-mono text-faint">{e.trace_id || '—'}<div>{e.delegation_id || 'root'}</div></td>
              <td className="px-4 py-3 text-dim">{new Date(e.created_at * 1000).toLocaleString()}</td>
            </tr>)}</tbody>
          </table>
        </div>
        {lineage.isError && <div className="p-4"><ErrorNote message={(lineage.error as Error).message} /></div>}
      </Panel>

      {!catalog.isError && (
      <Panel>
        <div className="border-b border-line p-4"><h3 className="font-medium text-paper">Human RBAC overrides</h3><p className="text-xs text-dim">Explicit allow/deny rules take precedence over the user's role. Admin only.</p></div>
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap gap-2">
            <input aria-label="User ID" placeholder="User ID" value={userId} onChange={(e) => setUserId(e.target.value)} className="min-w-[220px] flex-1 rounded border border-line bg-ink px-3 py-2 text-sm text-paper" />
            <Button variant="ghost" disabled={!userId.trim() || userAccess.isLoading} onClick={loadUserAccess}>Load overrides</Button>
          </div>
          <div className="grid gap-2 md:grid-cols-[1fr_150px_auto]">
            <select value={selectedPermission} onChange={(e) => setSelectedPermission(e.target.value)} className="rounded border border-line bg-ink px-3 py-2 text-sm text-paper">
              <option value="">Select permission</option>
              {(catalog.data?.permissions || []).map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <select value={effect} onChange={(e) => setEffect(e.target.value as 'allow' | 'deny')} className="rounded border border-line bg-ink px-3 py-2 text-sm text-paper"><option value="allow">Allow</option><option value="deny">Deny</option></select>
            <Button variant="ghost" disabled={!selectedPermission || overrides.some((o) => o.permission === selectedPermission)} onClick={() => setOverrides((v) => [...v, { permission: selectedPermission, effect }])}>Add override</Button>
          </div>
          <div className="space-y-2">{overrides.map((o) => <div key={o.permission} className="flex items-center justify-between rounded border border-line px-3 py-2 text-sm"><span className="font-mono text-paper">{o.permission}</span><span className="flex items-center gap-3"><span className={o.effect === 'allow' ? 'text-emerald-400' : 'text-red-300'}>{o.effect}</span><button className="text-dim hover:text-paper" onClick={() => setOverrides((v) => v.filter((x) => x.permission !== o.permission))}>Remove</button></span></div>)}</div>
          <Button disabled={!userId.trim() || saveAccess.isPending} onClick={() => saveAccess.mutate()}>Save user permissions</Button>
        </div>
      </Panel>
      )}
    </div>
  )
}
