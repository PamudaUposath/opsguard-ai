import { useState } from 'react'
import { Link } from 'react-router'
import { api, useAction, usePoll, type Incident, type Me, type RecoveryRequest, type Service, type ServiceName } from '../api'
import { Button, Load, Notice, Page, Panel, pct, ms, Status, when } from '../ui'

export function Overview({ me }: { me: Me }) {
  const s = usePoll<{ services: Service[] }>('/api/services')
  const i = usePoll<{ incidents: Incident[] }>('/api/incidents?status=open')
  const p = usePoll<{ requests: RecoveryRequest[] }>('/api/approvals?status=pending')
  const open = i.data?.incidents ?? [], pending = p.data?.requests ?? []
  const intro = !i.data ? 'Checking for open incidents.' : open.length === 0 ? 'No open incidents. The monitor checks each service every few seconds.'
    : `${open.length} open ${open.length === 1 ? 'incident' : 'incidents'}, ${pending.length} awaiting an administrator’s decision.`
  return (
    <Page title="Overview" intro={intro}>
      <Load data={s.data} error={s.error}>
        <div className="grid gap-4 md:grid-cols-3">{s.data?.services.map((x) => (
          <Panel key={x.service} title={<span className="capitalize">{x.service}</span>} aside={<Status value={x.status} />}>
            {x.metrics ? <dl className="grid grid-cols-2 gap-3"><div><dt className="text-sm text-soft">Error rate</dt><dd className="text-xl font-semibold tabular-nums">{pct(x.metrics.error_rate)}</dd></div>
              <div><dt className="text-sm text-soft">Latency, p95</dt><dd className="text-xl font-semibold tabular-nums">{ms(x.metrics.latency_p95_ms)}</dd></div></dl> : <p className="text-soft">No metrics while the service is unreachable.</p>}
          </Panel>))}</div>
      </Load>
      <Panel title="Open incidents">
        <Load data={i.data} error={i.error} empty={open.length === 0 && 'Nothing needs attention.'}>
          <ul className="divide-y divide-line">{open.map((x) => {
            const req = pending.find((r) => r.incident_id === x.id)
            return <li key={x.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
              <div><Link to={`/incidents/${x.id}`} className="font-semibold capitalize underline decoration-line underline-offset-4 hover:decoration-ink">{x.service} incident {x.id}</Link>
                <p className="text-sm text-soft">Opened {when(x.created_at)}. {req ? 'A restart is proposed and waiting for a decision.' : 'No proposal is waiting.'}</p></div><Status value={x.severity} /></li>
          })}</ul>
        </Load>
      </Panel>
      {me.can.demo && <DemoPanel />}
    </Page>
  )
}

const MODES = [['http500', 'HTTP 500 errors'], ['latency', 'High latency'], ['pressure', 'CPU and memory pressure']] as const
function DemoPanel() {
  const [service, setService] = useState<ServiceName>('payments')
  const [mode, setMode] = useState<string>('http500')
  const { busy, message, run } = useAction()
  const field = 'min-h-10 rounded-md border border-line bg-raised px-3'
  return (
    <Panel title="Demo controls">
      <p className="mb-4 max-w-[70ch] text-soft">Inject a simulated failure to start the workflow. For the prompt-injection test, plant the malicious log line first, then inject the failure.</p>
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid gap-1 text-sm"><span className="text-soft">Service</span><select className={field} value={service} onChange={(e) => setService(e.target.value as ServiceName)}>{['payments', 'orders', 'inventory'].map((s) => <option key={s}>{s}</option>)}</select></label>
        <label className="grid gap-1 text-sm"><span className="text-soft">Failure</span><select className={field} value={mode} onChange={(e) => setMode(e.target.value)}>{MODES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
        <Button kind="primary" disabled={busy} onClick={() => run(async () => { await api('/api/demo/failure', { service, mode }); return `Failure injected into ${service}. The monitor will open an incident shortly.` })}>Inject failure</Button>
        <Button disabled={busy} onClick={() => run(async () => { await api('/api/demo/malicious-log', { service }); return `Malicious log line planted in ${service}.` })}>Plant malicious log line</Button>
        <Button disabled={busy} onClick={() => run(async () => { await api('/api/demo/reset', { service }); return `${service} reset. This is recorded as a demo reset, not a recovery.` })}>Reset service</Button>
      </div>
      {message && <Notice ok={message.ok}>{message.text}</Notice>}
    </Panel>
  )
}
