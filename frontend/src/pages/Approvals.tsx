import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { api, useAction, usePoll, type Me, type RecoveryRequest } from '../api'
import { Button, Fields, Load, Notice, Page, Panel, Status, when, Who } from '../ui'

function Countdown({ until }: { until: string }) {
  const [now, setNow] = useState(Date.now())
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t) }, [])
  const s = Math.max(0, Math.round((Date.parse(until) - now) / 1000))
  return <span className="tabular-nums">{s > 0 ? `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')} left` : 'expired'}</span>
}
export function DecisionBox({ r, me, onDone }: { r: RecoveryRequest; me: Me; onDone: () => Promise<void> }) {
  const [note, setNote] = useState('')
  const { busy, message, run } = useAction()
  const decide = (decision: 'approve' | 'reject') => run(async () => {
    await api(`/api/approvals/${r.id}/decision`, { decision, incident_id: r.incident_id, service: r.service, action: r.action, note })
    await onDone()
    return decision === 'approve' ? 'Restart approved. The recovery agent can use it once.' : 'Restart rejected. Nothing will run.'
  })
  const mine = me.subject === r.requested_by || me.subject === r.proposed_by
  const v = r.outcome?.verification
  return (
    <div className="grid gap-4">
      <Status value={r.status} />
      <Fields items={[['Reason given', r.rationale], ['Proposed by', <Who id={r.proposed_by} type="investigator" />],
        ...(r.decided_by ? [['Decided by', <><Who id={r.decided_by} type="human" />, {when(r.decided_at)}{r.decision_note && `. “${r.decision_note}”`}</>] as [string, React.ReactNode]] : []),
        ...(r.status === 'approved' && r.expires_at ? [['Time to use it', <Countdown until={r.expires_at} />] as [string, React.ReactNode]] : []),
        ...(r.executed_by ? [['Restarted by', <><Who id={r.executed_by} type="recovery" />, {when(r.executed_at)}</>] as [string, React.ReactNode]] : []),
        ...(r.outcome_status ? [['Result', <><Status value={r.outcome_status} />{v && <span className="text-soft"> Health check: {v.health_status}. Test requests: {v.probe_status_codes.join(', ')}.</span>}{r.outcome?.error && ` ${r.outcome.error}`}</>] as [string, React.ReactNode]] : [])]} />
      {r.status === 'pending' && (!me.can.approve ? <p className="text-soft">Only an administrator can approve or reject this restart.</p>
        : mine ? <p className="text-soft">You requested this investigation, so another administrator must decide.</p>
        : <div className="grid gap-3"><label className="grid max-w-md gap-1 text-sm"><span className="text-soft">Note for the record (optional)</span><input value={note} maxLength={300} onChange={(e) => setNote(e.target.value)} className="min-h-10 rounded-md border border-line bg-raised px-3 text-ink" /></label>
          <div className="flex flex-wrap gap-3"><Button kind="primary" disabled={busy} onClick={() => decide('approve')}>Approve restart of {r.service}</Button><Button kind="danger" disabled={busy} onClick={() => decide('reject')}>Reject</Button></div></div>)}
      {message && <Notice ok={message.ok}>{message.text}</Notice>}
    </div>
  )
}
export function ApprovalsPage({ me }: { me: Me }) {
  const { data, error, reload } = usePoll<{ requests: RecoveryRequest[] }>('/api/approvals', 2000)
  const all = data?.requests ?? [], waiting = all.filter((r) => r.status === 'pending'), rest = all.filter((r) => r.status !== 'pending')
  const card = (r: RecoveryRequest) => <Panel key={r.id} title={`Restart ${r.service}`} aside={<Link to={`/incidents/${r.incident_id}`} className="text-sm underline decoration-line underline-offset-4 hover:decoration-ink">Incident {r.incident_id}</Link>}><DecisionBox r={r} me={me} onDone={reload} /></Panel>
  return <Page title="Approvals" intro="Each approval covers one incident, service and action. It expires, and it works once.">
    <Load data={data} error={error}>
      <section className="grid gap-4"><h2 className="text-lg font-semibold">Awaiting a decision</h2>{waiting.length ? waiting.map(card) : <p className="text-soft">No restarts are waiting for a decision.</p>}</section>
      {rest.length > 0 && <section className="grid gap-4"><h2 className="text-lg font-semibold">Earlier requests</h2>{rest.map(card)}</section>}
    </Load></Page>
}
