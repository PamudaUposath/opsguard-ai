import { useState } from 'react'
import { Link } from 'react-router'
import { usePoll, type AuditEvent, type Me } from '../api'
import { Load, Page, Panel, Status, Table, when, Who } from '../ui'

export function AuditTable({ events, link }: { events: AuditEvent[]; link?: boolean }) {
  if (!events.length) return <p className="text-soft">No events to show.</p>
  return <Table label="Audit events" head={['Time', 'Decision', 'Who', 'Action', 'Target', 'Reason', ...(link ? ['Incident'] : [])]}>{events.map((e) => <tr key={e.id}><td className="whitespace-nowrap">{when(e.ts)}</td><td><Status value={e.decision} /></td><td className="min-w-36"><Who id={e.actor} type={e.actor_type} /></td><td className="font-mono text-[13px]">{e.action}</td><td className="font-mono text-[13px]">{e.target}</td><td className="min-w-52 break-words">{e.reason}</td>{link && <td>{e.incident_id ? <Link className="underline decoration-line underline-offset-4" to={`/incidents/${e.incident_id}`}>{e.incident_id}</Link> : <span className="text-soft">None</span>}</td>}</tr>)}</Table>
}
export function AuditPage({ me }: { me: Me }) {
  const [filter, setFilter] = useState('')
  const { data, error } = usePoll<{ events: AuditEvent[] }>(me.can.audit ? `/api/audit?limit=200${filter && `&decision=${filter}`}` : null)
  return <Page title="Audit" intro="Who did what, and whether it was allowed. Entries cannot be edited or deleted through OpsGuard."
    actions={me.can.audit && <label className="text-sm text-soft">Show <select value={filter} onChange={(e) => setFilter(e.target.value)} className="ml-2 min-h-10 rounded-md border border-line bg-raised px-3 text-ink"><option value="">All decisions</option><option value="deny">Denied only</option><option value="allow">Allowed only</option></select></label>}>
    <Panel>{me.can.audit ? <Load data={data} error={error}><AuditTable events={data?.events ?? []} link /></Load> : <p>Your role does not include audit access. Ask an administrator if you need it.</p>}</Panel></Page>
}
