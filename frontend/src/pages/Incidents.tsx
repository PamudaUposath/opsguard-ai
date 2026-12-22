import { useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { api, useAction, usePoll, type AuditEvent, type Incident, type Me, type Timeline } from '../api'
import { Button, Fields, Load, Notice, Page, Panel, Status, Table, when, Who } from '../ui'
import { DecisionBox } from './Approvals'
import { AuditTable } from './Audit'
import { Report } from './Investigations'

const SIGNAL: Record<string, string> = { health_unhealthy: 'Health check', high_error_rate: 'Error rate', high_latency_p95_ms: 'Latency, p95 (ms)', high_cpu_pct: 'CPU (%)', high_memory_pct: 'Memory (%)', service_unreachable: 'Reachability' }

export function IncidentsPage() {
  const [filter, setFilter] = useState('')
  const { data, error } = usePoll<{ incidents: Incident[] }>(`/api/incidents${filter && `?status=${filter}`}`)
  return (
    <Page title="Incidents" intro="Opened by the monitor when a service crosses a threshold, and resolved once its signals clear."
      actions={<label className="text-sm text-soft">Show <select value={filter} onChange={(e) => setFilter(e.target.value)} className="ml-2 min-h-10 rounded-md border border-line bg-raised px-3 text-ink"><option value="">All</option><option value="open">Open</option><option value="resolved">Resolved</option></select></label>}>
      <Panel><Load data={data} error={error} empty={data?.incidents.length === 0 && 'No incidents to show.'}>
        <Table label="Incidents" head={['Incident', 'Status', 'Severity', 'Opened', 'Resolution']}>{data?.incidents.map((i) => <tr key={i.id}><td><Link className="font-semibold capitalize underline decoration-line underline-offset-4 hover:decoration-ink" to={`/incidents/${i.id}`}>{i.service} {i.id}</Link></td><td><Status value={i.status} /></td><td><Status value={i.severity} /></td><td className="whitespace-nowrap">{when(i.created_at)}</td><td className="min-w-48">{i.resolution ?? 'Not resolved'}</td></tr>)}</Table>
      </Load></Panel>
    </Page>
  )
}

function Step({ title, time, children }: { title: string; time?: string | null; children: ReactNode }) {
  return <li className="relative border-l-2 border-line pb-7 pl-6 last:pb-0"><span aria-hidden="true" className="absolute top-1.5 -left-[7px] size-3 rounded-full border-2 border-soft bg-ground" /><div className="mb-2 flex flex-wrap items-baseline justify-between gap-2"><h3 className="font-semibold">{title}</h3>{time && <time className="text-sm text-soft">{when(time)}</time>}</div>{children}</li>
}
/** Every refusal for this incident, including the investigator's blocked restart. */
function Blocked({ events }: { events: AuditEvent[] }) {
  return <ul className="grid gap-2">{events.map((e) => <li key={e.id}><Status value="deny" /> <span className="font-mono text-[13px]">{e.action}</span> by <Who id={e.actor} type={e.actor_type} />: {e.reason}</li>)}</ul>
}

export function IncidentPage({ me }: { me: Me }) {
  const { id } = useParams()
  const { data: t, error, reload } = usePoll<Timeline>(/^\d+$/.test(id ?? '') ? `/api/incidents/${id}` : null, 2000)
  const { busy, message, run } = useAction()
  if (!t) return <Page title="Incident"><Load data={null} error={/^\d+$/.test(id ?? '') ? error : 'That incident does not exist.'}>{null}</Load><Link to="/incidents" className="underline">All incidents</Link></Page>
  const inc = t.incident
  const active = t.investigations.some((v) => v.status === 'queued' || v.status === 'running')
  const undecided = t.recovery_requests.some((r) => r.status === 'pending' || r.status === 'approved')
  const denied = (t.audit ?? []).filter((e) => e.decision === 'deny').reverse()
  const steps = [...t.investigations.map((v) => ({ at: v.created_at, kind: 'inv' as const, v })), ...t.recovery_requests.map((r) => ({ at: r.created_at, kind: 'req' as const, r }))].sort((a, b) => a.at.localeCompare(b.at))
  return (
    <Page title={`${inc.service[0]?.toUpperCase()}${inc.service.slice(1)} incident ${inc.id}`} intro={inc.status === 'open' ? 'Open since ' + when(inc.created_at) : 'Resolved ' + when(inc.resolved_at)}
      actions={<div className="flex items-center gap-5"><Status value={inc.severity} /><Status value={inc.status} /></div>}>
      {error && <Notice ok={false}>{error} Showing the last data received.</Notice>}
      <Panel title="What happened">
        <ol>
          <Step title="Monitor detected a failure" time={inc.created_at}>
            <Table label="Detector signals" head={['Signal', 'Measured', 'Threshold']}>{inc.signals.map((s) => <tr key={s.signal}><td>{SIGNAL[s.signal] ?? s.signal}</td><td className="tabular-nums">{String(s.value)}</td><td className="tabular-nums">{String(s.threshold)}</td></tr>)}</Table>
          </Step>
          {steps.map((s) => s.kind === 'inv'
            ? <Step key={`v${s.v.id}`} title="AI investigation" time={s.v.started_at ?? s.v.created_at}><Report v={s.v} /></Step>
            : <Step key={`r${s.r.id}`} title={`Proposed recovery: restart ${s.r.service}`} time={s.r.created_at}><DecisionBox r={s.r} me={me} onDone={reload} /></Step>)}
          {denied.length > 0 && <Step title="Blocked attempts"><Blocked events={denied} /></Step>}
          {inc.status === 'resolved' && <Step title="Incident resolved" time={inc.resolved_at}><p>{inc.resolution}</p></Step>}
        </ol>
        {inc.status === 'open' && me.can.investigate && !active && !undecided && <div className="mt-5 border-t border-line pt-4"><Button disabled={busy} onClick={() => run(async () => { await api(`/api/incidents/${inc.id}/investigate`, {}); await reload(); return 'Investigation queued.' })}>Investigate again</Button>
          {me.can.approve && <p className="mt-2 text-sm text-soft">If you start it, a different administrator must decide on the result.</p>}</div>}
        {message && <Notice ok={message.ok}>{message.text}</Notice>}
      </Panel>
      {t.audit ? <Panel title="Audit trail for this incident"><AuditTable events={t.audit} /></Panel> : <Panel title="Audit trail for this incident"><p className="text-soft">Your role does not include audit access.</p></Panel>}
      <Fields items={[['Incident summary', inc.summary]]} />
    </Page>
  )
}
