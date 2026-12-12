import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, put, post } from '../lib/api'
import { Button, Empty, ErrorNote, Field, Panel, Select, useToast } from '../components/ui'

type Delegation = {
  delegation_id: string; parent_agent_id: string; child_agent_id: string
  parent_delegation_id: string | null; scopes: string[]; expires_at: number
  revoked_at: number | null; generation: number
}
type Lineage = { nodes: { id: string; kind: string }[]; edges: { source: string; target: string; delegation_id?: string; kind?: string; scopes?: string[]; revoked?: boolean; expired?: boolean; generation?: number }[] }
type Override = { role: string; permission: string; allowed: boolean; updated_by: string; updated_at: number }
type Audit = { event_id: string; actor_id: string; event_type: string; resource_id: string; details: Record<string, unknown>; created_at: number }

const ROLES = ['admin', 'developer', 'auditor', 'viewer']
const PERMISSIONS = [
  'org:create', 'org:delete', 'user:create', 'user:delete', 'user:assign_role',
  'agent:create', 'agent:delete', 'agent:revoke', 'traces:view_all',
  'audit:view', 'audit:verify', 'settings:edit', 'billing:view',
  'traces:view_own_org', 'dashboard:view',
]

function stamp(value: number) {
  return new Date(value * 1000).toLocaleString()
}

export default function Governance() {
  const toast = useToast()
  const qc = useQueryClient()
  const delegations = useQuery({ queryKey: ['governance', 'delegations'], queryFn: () => get<{ delegations: Delegation[] }>('/api/governance/delegations') })
  const lineage = useQuery({ queryKey: ['governance', 'lineage'], queryFn: () => get<Lineage>('/api/governance/lineage') })
  const overrides = useQuery({ queryKey: ['governance', 'rbac'], queryFn: () => get<{ overrides: Override[] }>('/api/governance/rbac') })
  const audit = useQuery({ queryKey: ['governance', 'audit'], queryFn: () => get<{ events: Audit[] }>('/api/governance/audit') })
  const [role, setRole] = useState('developer')
  const [permission, setPermission] = useState('agent:create')
  const [allowed, setAllowed] = useState('true')
  const save = useMutation({
    mutationFn: () => put('/api/governance/rbac', { role, permission, allowed: allowed === 'true' }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['governance', 'rbac'] }); qc.invalidateQueries({ queryKey: ['governance', 'audit'] }); toast('Permission override saved') },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const reset = useMutation({
    mutationFn: (item: { role: string; permission: string }) => post('/api/governance/rbac/reset', item),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['governance', 'rbac'] }); qc.invalidateQueries({ queryKey: ['governance', 'audit'] }); toast('Permission override reset to the built-in role matrix') },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const revoke = useMutation({
    mutationFn: (id: string) => post(`/api/governance/delegations/${encodeURIComponent(id)}/revoke`, {}),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['governance'] }); toast('Delegation tree revoked') },
    onError: (e: Error) => toast(e.message, 'error'),
  })
  const error = delegations.error || lineage.error || overrides.error || audit.error
  const items = delegations.data?.delegations || []
  const edges = lineage.data?.edges || []
  const rows = overrides.data?.overrides || []
  const events = audit.data?.events || []

  return <div className="space-y-5">
    <p className="max-w-3xl text-dim">Delegated authority, revocation, agent lineage and tenant-level permission overrides. Delegation tokens are verified against the authenticated agent identity and persistent server state.</p>
    {error && <ErrorNote message={(error as Error).message} />}
    <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      {[
        ['Delegations', items.length],
        ['Active', items.filter((d) => !d.revoked_at && d.expires_at * 1000 > Date.now()).length],
        ['Agent links', edges.length],
        ['RBAC overrides', rows.length],
      ].map(([label, value]) => <div key={label} className="rounded-lg border border-line bg-coal p-4"><div className="text-[13px] text-dim">{label}</div><div className="num mt-1 font-display text-[26px]">{value}</div></div>)}
    </div>
    <Panel title="Delegated authority">
      {items.length === 0 ? <Empty title="No delegated authority" text="Delegations appear when an authenticated parent agent grants scoped authority to a child agent." /> :
        <div className="overflow-x-auto"><table className="w-full min-w-[800px] text-left text-[13px]">
          <thead className="text-faint"><tr className="border-b border-line">{['Parent', 'Child', 'Scopes', 'Depth', 'Expires', 'Status', ''].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
          <tbody>{items.map((d) => {
            const state = d.revoked_at ? 'Revoked' : d.expires_at * 1000 <= Date.now() ? 'Expired' : 'Active'
            return <tr key={d.delegation_id} className="border-b border-line/60">
              <td className="px-3 py-2 font-mono text-[12px]">{d.parent_agent_id}</td>
              <td className="px-3 py-2 font-mono text-[12px]">{d.child_agent_id}</td>
              <td className="px-3 py-2 text-dim">{d.scopes.join(', ')}</td>
              <td className="num px-3 py-2">{d.generation}</td>
              <td className="px-3 py-2 text-dim">{stamp(d.expires_at)}</td>
              <td className="px-3 py-2">{state}</td>
              <td className="px-3 py-2">{state === 'Active' && <Button variant="danger" disabled={revoke.isPending} onClick={() => revoke.mutate(d.delegation_id)}>Revoke tree</Button>}</td>
            </tr>
          })}</tbody>
        </table></div>}
      <p className="px-4 py-3 text-[12px] text-faint">Revoking a delegation invalidates every descendant. Child grants must be a strict subset of the parent's scopes and cannot outlive the parent token's effective authority.</p>
    </Panel>
    <Panel title="Cross-agent lineage">
      {edges.length === 0 ? <Empty title="No agent lineage yet" text="Parent-to-child edges appear when agents delegate scoped authority." /> :
        <div className="divide-y divide-line">{edges.map((e, i) => <div key={e.delegation_id || `${e.source}:${e.target}:${e.kind}:${i}`} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-[13px]">
          <div><span className="font-mono text-paper">{e.source}</span><span className="mx-2 text-faint">→</span><span className="font-mono text-paper">{e.target}</span><div className="mt-1 text-[12px] text-dim">{e.kind === 'delegation' ? `${(e.scopes || []).join(', ')} · depth ${e.generation ?? 0}` : e.kind || 'Observed relationship'}</div></div>
          {e.kind === 'delegation' && <span className={e.revoked || e.expired ? 'text-block' : 'text-allow'}>{e.revoked ? 'Revoked' : e.expired ? 'Expired' : 'Active'}</span>}
        </div>)}</div>}
    </Panel>
    <Panel title="Human RBAC overrides">
      <div className="grid gap-3 p-4 md:grid-cols-4">
        <Field label="Role"><Select value={role} onChange={(e) => setRole(e.target.value)} options={ROLES} /></Field>
        <Field label="Permission"><Select value={permission} onChange={(e) => setPermission(e.target.value)} options={PERMISSIONS} /></Field>
        <Field label="Access"><Select value={allowed} onChange={(e) => setAllowed(e.target.value)} options={[{ value: 'true', label: 'Allow' }, { value: 'false', label: 'Deny' }]} /></Field>
        <div className="flex items-end"><Button variant="primary" disabled={save.isPending} onClick={() => save.mutate()}>Save override</Button></div>
      </div>
      {rows.length > 0 && <div className="overflow-x-auto border-t border-line"><table className="w-full text-left text-[13px]"><thead className="text-faint"><tr>{['Role', 'Permission', 'Effect', 'Updated by', 'Updated', ''].map((h) => <th key={h} className="px-4 py-2 font-normal">{h}</th>)}</tr></thead><tbody>{rows.map((r) => <tr key={r.role + r.permission} className="border-t border-line/60"><td className="px-4 py-2">{r.role}</td><td className="px-4 py-2 font-mono text-[12px]">{r.permission}</td><td className="px-4 py-2">{r.allowed ? 'Allow' : 'Deny'}</td><td className="px-4 py-2 text-dim">{r.updated_by}</td><td className="px-4 py-2 text-dim">{stamp(r.updated_at)}</td><td className="px-4 py-2"><Button disabled={reset.isPending} onClick={() => reset.mutate({ role: r.role, permission: r.permission })}>Reset</Button></td></tr>)}</tbody></table></div>}
      <p className="px-4 pb-3 text-[12px] text-faint">Overrides are scoped to the current tenant and organization. Only a human tenant admin can change them. No override means the built-in role matrix applies.</p>
    </Panel>
    <Panel title="Governance audit events">
      {events.length === 0 ? <Empty title="No governance changes" text="Delegation grants, revocations and RBAC changes are recorded here." /> :
        <div className="divide-y divide-line">{events.map((e) => <div key={e.event_id} className="flex flex-wrap justify-between gap-2 px-4 py-3 text-[13px]"><div><div className="text-paper">{e.event_type}</div><div className="font-mono text-[12px] text-faint">{e.resource_id} · actor {e.actor_id}</div></div><time className="text-[12px] text-dim">{stamp(e.created_at)}</time></div>)}</div>}
    </Panel>
  </div>
}
