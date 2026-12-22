import { useState } from 'react'
import { usePoll, type LogLine, type Me, type Sample, type Service, type ServiceName } from '../api'
import { LineChart } from '../Chart'
import { Load, ms, Page, Panel, pct, Status } from '../ui'

export function ServicesPage({ me }: { me: Me }) {
  const { data, error } = usePoll<{ services: Service[] }>('/api/services')
  return <Page title="Services" intro="Live health of the three simulated services."><Load data={data} error={error}>{data?.services.map((s) => <ServiceCard key={s.service} s={s} logs={me.can.logs} />)}</Load></Page>
}
function ServiceCard({ s, logs }: { s: Service; logs: boolean }) {
  const h = usePoll<{ samples: Sample[] }>(`/api/services/${s.service}/history?limit=100`)
  const [show, setShow] = useState(false)
  const m = s.metrics
  return (
    <Panel title={<span className="capitalize">{s.service}</span>} aside={<Status value={s.status} />}>
      <Load data={h.data} error={h.error}><div className="grid gap-6 lg:grid-cols-2">
        <LineChart title="Error rate" samples={h.data?.samples ?? []} value={(x) => x.error_rate} format={pct} floor={1} />
        <LineChart title="Latency, p95" samples={h.data?.samples ?? []} value={(x) => x.latency_p95_ms} format={ms} floor={10} />
      </div></Load>
      {m && <p className="mt-4 text-sm text-soft">CPU {m.cpu_pct}%, memory {m.memory_pct}%, {m.requests_total} requests since start, {s.restarts ?? 0} {s.restarts === 1 ? 'restart' : 'restarts'}.</p>}
      {logs && <button type="button" aria-expanded={show} onClick={() => setShow(!show)} className="mt-3 min-h-10 text-sm font-semibold underline decoration-line underline-offset-4">{show ? 'Hide logs' : 'Show recent logs'}</button>}
      {show && <Logs service={s.service} />}
    </Panel>
  )
}
function Logs({ service }: { service: ServiceName }) {
  const { data, error } = usePoll<{ logs: LogLine[] }>(`/api/services/${service}/logs?limit=30`)
  return <Load data={data} error={error} empty={data?.logs.length === 0 && 'No log lines yet.'}>
    <ol tabIndex={0} aria-label={`${service} logs`} className="max-h-72 overflow-auto rounded-md bg-ground p-3 font-mono text-[13px]">{data?.logs.slice().reverse().map((l, i) => <li key={`${l.ts}${i}`} className="grid gap-x-3 py-0.5 sm:grid-cols-[auto_4.5rem_1fr]"><span className="text-soft">{l.ts.slice(11, 19)}</span><span className={l.level === 'ERROR' ? 'text-bad' : l.level === 'WARNING' ? 'text-warn' : 'text-soft'}>{l.level}</span><span className="min-w-0 break-words">{l.injected && <b>[planted test line] </b>}{l.message}</span></li>)}</ol></Load>
}
